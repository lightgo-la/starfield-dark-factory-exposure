"""The HTTP-independent core: routing, authentication, the §4 check order, idempotency (§12),
journaling and the state transitions. `Service.handle` maps one request to (status, body)."""
from __future__ import annotations

import json
import os
import re
import sys
import threading
import traceback
from urllib.parse import parse_qs, unquote

from . import planner
from .dashboard import PAGE
from .state import (Advisory, IdemRecord, State, idem_record, named, package_key, validate_reset,
                    vkey)
from .validation import (ECOSYSTEMS, ID_RE, Invalid, canonical, day_of, ecosystem_of, exact, id_of,
                         idempotency_key, int_in, package_of, packages_of, parse_body, ranges_of,
                         requires_of, text_of, version_of, windows_of)
from .wal import Journal

JSON_LIMIT = 4 * 1024 * 1024
BULK_LIMIT = 512 * 1024 * 1024        # /_test/import and /_test/reset


class ApiError(Exception):
    """A refusal with the status and code the spec gives."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def dump(value) -> bytes:
    """A JSON value as response bytes."""
    return json.dumps(value, separators=(",", ":")).encode("utf-8")


def error_body(code: str, message: str) -> bytes:
    """The body of an error response (spec §4)."""
    return dump({"error": {"code": code, "message": message}})


# ---- the mutating requests: validate -> check -> apply -------------------------------------

def v_release(body: dict, _path: tuple) -> dict:
    exact(body, ("package", "version", "day"), ("ecosystem", "requires"))
    ecosystem = ecosystem_of(body)
    version_of(body["version"], ecosystem)
    package = package_of(body["package"])
    return {"ecosystem": ecosystem, "package": package, "version": body["version"],
            "day": day_of(body["day"]),
            "requires": requires_of(body.get("requires", []), ecosystem, package)}


def v_advisory(body: dict, _path: tuple) -> dict:
    exact(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
          ("ecosystem",))
    ecosystem = ecosystem_of(body)
    return {"advisory_id": id_of(body["advisory_id"], "advisory_id"), "ecosystem": ecosystem,
            "package": package_of(body["package"]), "ranges": ranges_of(body["ranges"], ecosystem),
            "severity": int_in(body["severity"], 0, 100, "severity"),
            "likelihood": int_in(body["likelihood"], 0, 1000, "likelihood"),
            "day": day_of(body["day"])}


def v_exploited(body: dict, path: tuple) -> dict:
    exact(body, ("day",))
    return {"advisory_id": path[0], "day": day_of(body["day"])}


def v_scan(body: dict, path: tuple) -> dict:
    exact(body, ("day", "packages"))
    return {"deployment_id": path[0], "day": day_of(body["day"]),
            "packages": [list(p) for p in packages_of(body["packages"])]}


def v_change(body: dict, path: tuple) -> dict:
    exact(body, ("day",), ("criticality", "windows"))
    if "criticality" not in body and "windows" not in body:
        raise Invalid("a change carries criticality or windows")
    out = {"deployment_id": path[0], "day": day_of(body["day"])}
    if "criticality" in body:
        out["criticality"] = int_in(body["criticality"], 1, 5, "criticality")
    if "windows" in body:
        out["windows"] = windows_of(body["windows"])
    return out


def v_token(body: dict, _path: tuple) -> dict:
    exact(body, ("token", "day"), ("role", "team_id"))
    if ("role" in body) == ("team_id" in body):
        raise Invalid("name exactly one of role and team_id")
    out = {"token": text_of(body["token"], "token"), "day": day_of(body["day"])}
    if "role" in body:
        if body["role"] not in ("feed", "scanner"):
            raise Invalid("role must be feed or scanner")
        out["role"] = body["role"]
    else:
        out["team_id"] = id_of(body["team_id"], "team_id")
    return out


def v_plan(body: dict, _path: tuple) -> dict:
    exact(body, ("day", "slots"))
    return {"day": day_of(body["day"]), "slots": int_in(body["slots"], 0, 1000, "slots")}


def v_yank(body: dict, _path: tuple) -> dict:
    exact(body, ("package", "version", "day"), ("ecosystem",))
    ecosystem = ecosystem_of(body)
    version_of(body["version"], ecosystem)
    return {"ecosystem": ecosystem, "package": package_of(body["package"]),
            "version": body["version"], "day": day_of(body["day"])}


def v_freeze(body: dict, _path: tuple) -> dict:
    exact(body, ("deployment_id", "from", "until", "day"))
    out = {"deployment_id": id_of(body["deployment_id"], "deployment_id"),
           "from": day_of(body["from"]), "until": day_of(body["until"]),
           "day": day_of(body["day"])}
    if out["from"] < out["day"]:
        raise Invalid("from must be day or later")
    if out["until"] < out["from"]:
        raise Invalid("until must be from or later")
    return out


def c_release(state: State, a: dict, _caller: str) -> None:
    key = package_key(a["ecosystem"], a["package"])
    if state.release_text(key, vkey(key, a["version"])) is not None:
        raise ApiError(409, "already_released", "that package and version are already released")


def c_advisory(state: State, a: dict, _caller: str) -> None:
    if a["advisory_id"] in state.advisories:
        raise ApiError(409, "already_exists", "that advisory_id is already known")


def c_exploited(state: State, a: dict, _caller: str) -> None:
    if state.advisories[a["advisory_id"]].exploited_day is not None:
        raise ApiError(409, "already_exploited", "that advisory is already flagged")


def c_scan(state: State, a: dict, _caller: str) -> None:
    for ecosystem, package, version in a["packages"]:
        key = package_key(ecosystem, package)
        if state.release_text(key, vkey(key, version)) is None:
            raise ApiError(409, "unknown_release",
                           f"{ecosystem} {package} {version} has not been released")


def c_change(_state: State, _a: dict, _caller: str) -> None:
    return None


def c_token(state: State, a: dict, _caller: str) -> None:
    if "team_id" in a and a["team_id"] not in state.teams:
        raise ApiError(404, "not_found", "no such team")
    if a["token"] in state.ever_held:
        raise ApiError(409, "token_taken", "that token is or has been held")


def c_plan(state: State, a: dict, _caller: str) -> None:
    if a["day"] in state.plans:
        raise ApiError(409, "already_planned", "that day already has a plan")
    a["upgrades"] = planner.make_plan(state, a["day"], a["slots"])


def c_yank(state: State, a: dict, _caller: str) -> None:
    key = package_key(a["ecosystem"], a["package"])
    at = vkey(key, a["version"])
    if state.release_text(key, at) is None:
        raise ApiError(409, "unknown_release", "that version has not been released")
    if at in state.yanked.get(key, ()):
        raise ApiError(409, "already_yanked", "that release is already yanked")


def c_freeze(state: State, a: dict, caller: str) -> None:
    deployment = state.deployments.get(a["deployment_id"])
    if deployment is None or (caller_kind(caller) == "team"
                              and caller != f"team:{deployment.team_id}"):
        raise ApiError(404, "not_found", "no such deployment")


def a_release(state: State, a: dict):
    key = package_key(a["ecosystem"], a["package"])
    state.add_release(key, a["version"], a["day"], a["requires"])
    return 201, {"release": {**named(key), "version": a["version"], "day": a["day"],
                             "requires": a["requires"]}}


def a_advisory(state: State, a: dict):
    advisory = Advisory(a["advisory_id"], package_key(a["ecosystem"], a["package"]), a["ranges"],
                        a["severity"], a["likelihood"], a["day"])
    state.add_advisory(advisory)
    return 201, {"advisory": advisory.view()}


def a_exploited(state: State, a: dict):
    advisory = state.advisories[a["advisory_id"]]
    advisory.exploited_day = a["day"]
    return 200, {"advisory": advisory.view()}


def a_scan(state: State, a: dict):
    state.apply_scan(a["deployment_id"], a["day"],
                     [(package_key(e, p), v) for e, p, v in a["packages"]])
    return 200, {"deployment": state.deployments[a["deployment_id"]].view()}


def a_change(state: State, a: dict):
    state.apply_change(a["deployment_id"], a["day"], a.get("criticality"), a.get("windows"))
    return 200, {"deployment": state.deployments[a["deployment_id"]].view()}


def a_token(state: State, a: dict):
    if "role" in a:
        state.rotate_token(a["role"], a["token"])
        return 200, {"token": {"role": a["role"], "day": a["day"]}}
    state.rotate_token(f"team:{a['team_id']}", a["token"])
    return 200, {"token": {"team_id": a["team_id"], "day": a["day"]}}


def a_plan(state: State, a: dict):
    plan = {"day": a["day"], "slots": a["slots"], "upgrades": a["upgrades"]}
    state.plans[a["day"]] = plan
    return 201, {"plan": plan}


def a_yank(state: State, a: dict):
    key = package_key(a["ecosystem"], a["package"])
    return 200, {"yank": state.add_yank(key, vkey(key, a["version"]), a["day"])}


def a_freeze(state: State, a: dict):
    state.deployments[a["deployment_id"]].freezes.append((a["from"], a["until"], a["day"]))
    return 201, {"freeze": {"deployment_id": a["deployment_id"], "from": a["from"],
                            "until": a["until"], "day": a["day"]}}


OPS = {  # name -> (validate, check, apply)
    "release": (v_release, c_release, a_release),
    "advisory": (v_advisory, c_advisory, a_advisory),
    "exploited": (v_exploited, c_exploited, a_exploited),
    "scan": (v_scan, c_scan, a_scan),
    "change": (v_change, c_change, a_change),
    "token": (v_token, c_token, a_token),
    "plan": (v_plan, c_plan, a_plan),
    "yank": (v_yank, c_yank, a_yank),
    "freeze": (v_freeze, c_freeze, a_freeze),
}

# ---- routes ---------------------------------------------------------------------------------

ID = r"([^/]+)"
ROUTES = [  # (method, pattern, name, callers allowed; None = no token)
    ("GET", r"/health", "health", None),
    ("GET", r"/summary", "summary", {"ops"}),
    ("GET", r"/exposures", "exposures", {"ops", "team"}),
    ("GET", rf"/deployments/{ID}", "deployment", {"ops", "team"}),
    ("GET", rf"/advisories/{ID}", "advisory_get", {"ops"}),
    ("POST", r"/releases", "release", {"feed"}),
    ("POST", r"/advisories", "advisory", {"feed"}),
    ("POST", rf"/advisories/{ID}/exploited", "exploited", {"feed"}),
    ("POST", rf"/deployments/{ID}/scans", "scan", {"scanner"}),
    ("POST", rf"/deployments/{ID}/changes", "change", {"ops"}),
    ("POST", r"/tokens", "token", {"ops"}),
    ("POST", r"/plans", "plan", {"ops"}),
    ("POST", r"/yanks", "yank", {"feed"}),
    ("POST", r"/freezes", "freeze", {"ops", "team"}),
    ("GET", r"/dashboard", "dashboard", None),
    ("GET", r"/_test/export", "export", None),
    ("POST", r"/_test/import", "import", None),
    ("POST", r"/_test/reset", "reset", None),
]
COMPILED = [(m, re.compile(p), n, roles) for m, p, n, roles in ROUTES]


def caller_kind(caller: str) -> str:
    """`feed`, `scanner`, `ops` or `team`."""
    return "team" if caller.startswith("team:") else caller


class Service:  # pylint: disable=too-many-instance-attributes
    """The service: one state, one journal, one lock."""

    def __init__(self, data_dir: str):
        self.lock = threading.Lock()
        self.journal = Journal(data_dir)
        empty = State({"teams": [], "deployments": [], "feed_token": "", "scanner_token": "",
                       "ops_token": ""})
        empty.current_token.clear()
        empty.token_owner.clear()
        empty.ever_held.clear()
        self.state = empty

    # ---- start: replay the journal -------------------------------------------------------

    def start(self) -> None:
        """Rebuild the state from the journal."""
        for record in self.journal.load():
            kind = record["op"]
            if kind == "reset":
                self.state = State(record["config"])
            elif kind == "import":
                self.state = State.from_export(record["doc"])
            else:
                if kind != "idem":
                    _, _, apply_ = OPS[kind]
                    apply_(self.state, record["a"])
                    self.state.highest_day = max(self.state.highest_day, record["a"]["day"])
                caller, key, path, body, status, response = record["k"]
                self.state.idem[(caller, key)] = IdemRecord(path, body, status, response)

    # ---- one request ---------------------------------------------------------------------

    def handle(self, method: str, target: str, headers, raw: bytes) -> tuple[int, bytes, str]:
        """Answer one request: (status, body bytes, content type)."""
        try:
            found = self._route(method, target, headers, raw)
            return found if len(found) == 3 else (*found, "application/json")
        except ApiError as refusal:
            return refusal.status, error_body(refusal.code, refusal.message), "application/json"
        except Invalid as invalid:
            return 422, error_body("validation_failed", str(invalid)), "application/json"
        except Exception:  # pylint: disable=broad-exception-caught
            traceback.print_exc()
            return (500, error_body("internal_error", "the service failed on this request"),
                    "application/json")

    def _route(self, method: str, target: str, headers, raw: bytes) -> tuple:  # pylint: disable=too-many-return-statements
        path, _, query = target.partition("?")
        found = None
        wrong_method = False
        for allowed, pattern, name, roles in COMPILED:
            matched = pattern.fullmatch(path)
            if matched:
                if allowed == method:
                    found = (name, roles, [unquote(g) for g in matched.groups()])
                    break
                wrong_method = True
        if found is None:
            if wrong_method:
                raise ApiError(405, "method_not_allowed", f"{method} is not allowed here")
            raise ApiError(404, "not_found", "no such endpoint")
        name, roles, ids = found
        if name == "health":
            return 200, dump({"status": "ok"})
        if name == "dashboard":
            return 200, PAGE, "text/html; charset=utf-8"
        with self.lock:
            if roles is None:
                return self._test(name, raw)
            caller = self._authenticate(headers)
            if caller_kind(caller) not in roles:
                raise ApiError(403, "forbidden", "this caller may not do that")
            if method == "GET":
                return self._read(name, caller, ids, query)
            return self._write(name, caller, path, ids, headers, raw)

    def _authenticate(self, headers) -> str:
        header = headers.get("Authorization")
        if header:
            scheme, _, token = header.partition(" ")
            if scheme.lower() == "bearer" and token:
                caller = self.state.token_owner.get(token)
                if caller is not None:
                    return caller
        raise ApiError(401, "unauthenticated", "a known bearer token is required")

    # ---- reads ---------------------------------------------------------------------------

    def _visible(self, caller: str, deployment_id: str):
        deployment = self.state.deployments.get(deployment_id)
        if deployment is None or (caller_kind(caller) == "team"
                                  and caller != f"team:{deployment.team_id}"):
            raise ApiError(404, "not_found", "no such deployment")
        return deployment

    def _read(self, name: str, caller: str, ids: list, query: str) -> tuple[int, bytes]:
        state = self.state
        if name == "summary":
            return 200, dump(state.summary(self._as_of(parse_qs(query, keep_blank_values=True))))
        if name == "deployment":
            deployment = self._visible(caller, ids[0])
            as_of = self._as_of(parse_qs(query, keep_blank_values=True))
            return 200, dump({"deployment": deployment.view() if as_of is None
                              else deployment.view_at(as_of)})
        if name == "advisory_get":
            advisory = state.advisories.get(ids[0])
            if advisory is None:
                raise ApiError(404, "not_found", "no such advisory")
            return 200, dump({"advisory": advisory.view()})
        return self._exposures(caller, query)

    def _as_of(self, params: dict) -> int | None:
        """The `as_of` day of a read: 0 to the highest accepted day, and not before the first
        day the history reaches back to (stage-3 spec, "Reading the past")."""
        if "as_of" not in params:
            return None
        if len(params["as_of"]) > 1:
            raise Invalid("as_of is repeated")
        text = params["as_of"][0]
        if not re.fullmatch(r"[0-9]{1,9}", text):
            raise Invalid("as_of must be a day")
        day = int(text)
        if day > self.state.highest_day:
            raise Invalid("as_of is after the highest accepted day")
        if day < self.state.history_from:
            raise Invalid(f"as_of is before day {self.state.history_from}, which is as far back "
                          "as this service knows")
        return day

    def _exposures(self, caller: str, query: str) -> tuple[int, bytes]:
        params = parse_qs(query, keep_blank_values=True)
        for values in params.values():
            if len(values) > 1:
                raise Invalid("a query parameter is repeated")
        deployment_id = params["deployment_id"][0] if "deployment_id" in params else None
        if deployment_id is not None:
            self._visible(caller, deployment_id)
        limit = 100
        if "limit" in params:
            text = params["limit"][0]
            if not re.fullmatch(r"[0-9]{1,9}", text) or not 1 <= int(text) <= 500:
                raise Invalid("limit must be an integer from 1 to 500")
            limit = int(text)
        after = None
        if "after" in params:
            parts = params["after"][0].split("/")
            if len(parts) != 2 or not all(ID_RE.fullmatch(p) for p in parts):
                raise Invalid("after must be <deployment_id>/<advisory_id>")
            after = (parts[0], parts[1])
        ecosystem = None
        if "ecosystem" in params:
            ecosystem = params["ecosystem"][0]
            if ecosystem not in ECOSYSTEMS:
                raise Invalid("ecosystem must be one of " + ", ".join(ECOSYSTEMS))
        as_of = self._as_of(params)
        team_id = caller[5:] if caller_kind(caller) == "team" else None
        rows, more = self.state.list_exposures(team_id, deployment_id, ecosystem, limit, after,
                                               as_of)
        return 200, dump({"exposures": rows, "has_more": more})

    # ---- writes --------------------------------------------------------------------------

    def _write(self, name: str, caller: str, path: str, ids: list, headers,  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
               raw: bytes) -> tuple[int, bytes]:
        state = self.state
        if name in ("exploited",) and ids[0] not in state.advisories:
            raise ApiError(404, "not_found", "no such advisory")
        if name in ("scan", "change") and ids[0] not in state.deployments:
            raise ApiError(404, "not_found", "no such deployment")
        validate, check, apply_ = OPS[name]
        body = parse_body(raw)
        args = validate(body, tuple(ids))
        key = idempotency_key(headers)
        text = canonical(body)
        seen = state.idem.get((caller, key))
        if seen is not None:
            if seen.path == path and seen.body == text:
                return seen.status, dump(seen.response)
            raise ApiError(409, "idempotency_key_reuse",
                           "that Idempotency-Key was used for a different request")
        try:
            if args["day"] < state.highest_day:
                raise ApiError(409, "stale_time", "day is older than one already accepted")
            check(state, args, caller)
        except ApiError as refusal:     # a refusal is a response too: a repeat gets it again
            response ={"error": {"code": refusal.code, "message": refusal.message}}
            self._commit({"op": "idem"}, caller, key, idem_record(path, body, refusal.status,
                                                                  response))
            return refusal.status, dump(response)
        status, response = apply_(state, args)
        state.highest_day = max(state.highest_day, args["day"])
        self._commit({"op": name, "a": args}, caller, key, idem_record(path, body, status,
                                                                       response))
        return status, dump(response)

    def _commit(self, record: dict, caller: str, key: str, idem: IdemRecord) -> None:
        """Journal a completed request durably, then remember its response."""
        record["k"] = [caller, key, idem.path, idem.body, idem.status, idem.response]
        try:
            self.journal.append(record)
        except OSError:
            traceback.print_exc()
            os._exit(70)  # memory has moved on of the disk: restart and replay the journal
        self.state.idem[(caller, key)] = idem

    # ---- /_test --------------------------------------------------------------------------

    def _test(self, name: str, raw: bytes) -> tuple[int, bytes]:
        if name == "export":
            return 200, dump(self.state.export())
        body = parse_body(raw)
        if name == "reset":
            try:
                config = validate_reset(body)
            except (KeyError, TypeError, ValueError, AttributeError, IndexError) as why:
                raise Invalid(f"not a valid reset body: {str(why)[:80]}") from None
            fresh = State(config)
            self.journal.replace({"op": "reset", "config": config})
        else:
            try:
                fresh = State.from_export(body)
            except (Invalid, KeyError, TypeError, ValueError, AttributeError, IndexError) as why:
                raise Invalid(f"not a document this service produced: {str(why)[:80]}") from None
            self.journal.replace({"op": "import", "doc": fresh.export()})
        self.state = fresh
        return 204, b""


def data_dir() -> str:
    """Where the journal lives."""
    return os.environ.get("DATA_DIR", "/data")


def log(*parts) -> None:
    """A line on stderr."""
    print(*parts, file=sys.stderr, flush=True)


__all__ = ["Service", "ApiError", "data_dir", "log"]
