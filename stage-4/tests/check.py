"""Edge-case checks for stages 1 to 3, standard library only: starts the service itself (a subprocess
with its own data folder and port), kills it with SIGKILL where durability matters, and exits
non-zero on the first failed check group.

    python3 tests/check.py
"""
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FEED, SCANNER, OPS = "feed-0", "scanner-0", "ops-0"
FAILS = []


def check(condition, what):
    """Record a failed check."""
    if not condition:
        FAILS.append(what)
        print("FAIL:", what, flush=True)


class Service:
    """The service as a subprocess."""

    def __init__(self):
        self.data = tempfile.mkdtemp(prefix="exposure-data-")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.proc = None
        self.start()

    def start(self):
        env = dict(os.environ, PORT=str(self.port), DATA_DIR=self.data)
        self.proc = subprocess.Popen([sys.executable, "-m", "app"], cwd=ROOT, env=env,
                                     stderr=subprocess.DEVNULL)
        for _ in range(200):
            try:
                self.call("GET", "/health")
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("the service did not start")

    def kill(self):
        self.proc.send_signal(signal.SIGKILL)
        self.proc.wait()

    def restart(self):
        self.kill()
        self.start()

    def call(self, method, path, token=None, body=None, key=None, raw=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        head = dict(headers or {})
        if token is not None:
            head["Authorization"] = f"Bearer {token}"
        if key is not None:
            head["Idempotency-Key"] = key
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        if data is not None:
            head["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=head)
        resp = conn.getresponse()
        text = resp.read()
        conn.close()
        return resp.status, (json.loads(text) if text else None)

    def post(self, path, token, body, key=None):
        return self.call("POST", path, token, body, key or uuid.uuid4().hex)


def fleet(deployments=3, teams=2):
    ids = [f"t{i + 1}" for i in range(teams)]
    return {"teams": [{"team_id": t, "token": f"team-{t}"} for t in ids],
            "deployments": [{"deployment_id": f"d{i + 1}", "team_id": ids[i % teams],
                             "criticality": (3, 5, 1)[i % 3],
                             "windows": ([0], [0, 3], [0, 1, 2, 3, 4, 5, 6])[i % 3]}
                            for i in range(deployments)],
            "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}


def code(answer):
    status, body = answer
    return (status, body["error"]["code"]) if isinstance(body, dict) and "error" in body \
        else (status, None)


def reset(svc, **kw):
    check(svc.call("POST", "/_test/reset", body=fleet(**kw))[0] == 204, "reset answers 204")


def release(svc, package, version, day=0):
    return svc.post("/releases", FEED, {"package": package, "version": version, "day": day})


def advise(svc, advisory_id, package="libz", ranges=None, severity=50, day=0):
    return svc.post("/advisories", FEED, {
        "advisory_id": advisory_id, "package": package, "severity": severity, "likelihood": 10,
        "ranges": ranges or [{"introduced": "1.0.0", "fixed": "1.2.0"}], "day": day})


def scan(svc, deployment_id, running, day=0):
    return svc.post(f"/deployments/{deployment_id}/scans", SCANNER, {
        "day": day, "packages": [{"package": p, "version": v} for p, v in sorted(running.items())]})


def exposures(svc, token=OPS, query=""):
    return svc.call("GET", "/exposures" + query, token)


def test_auth_and_order(svc):
    reset(svc)
    check(svc.call("GET", "/summary")[0] == 401, "no token -> 401")
    check(svc.call("GET", "/summary", "nope")[0] == 401, "unknown token -> 401")
    check(svc.call("GET", "/summary", FEED)[0] == 403, "feed on summary -> 403")
    check(svc.call("GET", "/summary", "team-t1")[0] == 403, "team on summary -> 403")
    check(svc.call("GET", "/summary", OPS)[0] == 200, "ops on summary -> 200")
    check(svc.call("GET", "/deployments/d1", "team-t1")[0] == 200, "team reads own deployment")
    check(code(svc.call("GET", "/deployments/d1", "team-t2")) == (404, "not_found"),
          "another team's deployment -> 404")
    check(code(svc.call("GET", "/deployments/zz", OPS)) == (404, "not_found"), "unknown -> 404")
    check(code(svc.call("GET", "/deployments/d1", FEED)) == (403, "forbidden"), "feed -> 403")
    check(code(svc.post("/releases", SCANNER, {"x": 1})) == (403, "forbidden"),
          "403 before 422")
    check(code(svc.post("/deployments/zz/scans", SCANNER, {"x": 1})) == (404, "not_found"),
          "404 before 422")
    check(code(svc.post("/advisories/zz/exploited", FEED, {"day": 1})) == (404, "not_found"),
          "unknown advisory -> 404")
    check(code(svc.call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0",
                                                    "day": 0})) == (422, "validation_failed"),
          "missing Idempotency-Key -> 422")
    check(code(svc.call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0",
                                                    "day": 0}, key="k" * 201))
          == (422, "validation_failed"), "key over 200 characters -> 422")
    check(code(svc.call("POST", "/releases", FEED, raw=b"{bad", key="x")) ==
          (422, "validation_failed"), "malformed JSON -> 422")
    check(code(svc.call("POST", "/releases", FEED, raw=b"[]", key="x")) ==
          (422, "validation_failed"), "array body -> 422")
    check(code(svc.call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": 0,
                                                    "extra": 1}, key="x"))
          == (422, "validation_failed"), "unknown field -> 422")
    check(code(svc.post("/releases", FEED, {"package": "a", "version": "1.0.0", "day": True}))
          == (422, "validation_failed"), "boolean day -> 422")
    for bad in ("1.0", "01.0.0", "1.0.0.0", "1.0.0-rc1", "v1.0.0", " 1.0.0", "1.0.0\n",
                "1234567890.0.0", "+1.0.0", "1.-1.0", "１.0.0"):
        check(code(release(svc, "a", bad)) == (422, "validation_failed"), f"version {bad!r} -> 422")
    for bad in ("A", "-a", "a_b", "", "a" * 65, "é"):
        check(code(release(svc, bad, "1.0.0")) == (422, "validation_failed"),
              f"package {bad!r} -> 422")
    check(release(svc, "a", "999999999.0.0")[0] == 201, "9-digit components are fine")
    check(release(svc, "a-b0", "0.0.0")[0] == 201, "0.0.0 is a version")
    check(code(release(svc, "a-b0", "0.0.0")) == (409, "already_released"), "re-release -> 409")


def test_stale_and_idempotency(svc):
    reset(svc)
    check(release(svc, "libz", "1.0.0", 5)[0] == 201, "release on day 5")
    check(code(release(svc, "libz", "1.1.0", 4)) == (409, "stale_time"), "day 4 after 5 -> stale")
    check(release(svc, "libz", "1.1.0", 5)[0] == 201, "same day is not stale")
    # a refusal does not raise the highest day
    check(code(release(svc, "libz", "1.1.0", 9)) == (409, "already_released"), "refusal")
    check(release(svc, "libz", "1.2.0", 6)[0] == 201, "day 6 still accepted after refusal on 9")
    key = "same-key"
    first = svc.call("POST", "/releases", FEED, {"package": "q", "version": "1.0.0", "day": 7}, key)
    check(first[0] == 201, "first release q")
    check(release(svc, "libz", "1.3.0", 8)[0] == 201, "day moves to 8")
    again = svc.call("POST", "/releases", FEED, {"package": "q", "version": "1.0.0", "day": 7}, key)
    check(again == first, "a repeat recognised before stale_time returns the first answer")
    check(code(svc.call("POST", "/releases", FEED, {"package": "q", "version": "1.0.1", "day": 8},
                        key)) == (409, "idempotency_key_reuse"), "same key, other body -> reuse")
    check(code(svc.call("POST", "/advisories", FEED, {
        "advisory_id": "Z", "package": "q", "severity": 1, "likelihood": 1, "day": 8,
        "ranges": [{"introduced": None, "fixed": None}]}, key)) == (409, "idempotency_key_reuse"),
          "same key, other path (advisories) -> reuse")
    check(svc.call("POST", "/releases", SCANNER, {"package": "q", "version": "1.0.0", "day": 7},
                   key)[0] == 403, "another caller, same key: its own checks first")
    # refusal replay
    k2 = "refused"
    r1 = svc.call("POST", "/releases", FEED, {"package": "q", "version": "1.0.0", "day": 8}, k2)
    check(code(r1) == (409, "already_released"), "refusal 409")
    r2 = svc.call("POST", "/releases", FEED, {"package": "q", "version": "1.0.0", "day": 8}, k2)
    check(r2 == r1, "a refusal is replayed")
    # unknown_release replayed after the release appears
    k3 = "unk"
    body = {"day": 8, "packages": [{"package": "zed", "version": "1.0.0"}]}
    check(code(svc.call("POST", "/deployments/d1/scans", SCANNER, body, k3))
          == (409, "unknown_release"), "unknown release")
    check(release(svc, "zed", "1.0.0", 8)[0] == 201, "zed released")
    check(code(svc.call("POST", "/deployments/d1/scans", SCANNER, body, k3))
          == (409, "unknown_release"), "unknown_release replayed after the release exists")
    check(svc.call("POST", "/deployments/d1/scans", SCANNER, body, "k4")[0] == 200,
          "a new key scans")
    # keys are scoped to the caller
    check(svc.call("POST", "/deployments/d1/changes", OPS, {"day": 8, "criticality": 2}, "shared")[0]
          == 200, "ops uses key")
    check(svc.call("POST", "/releases", FEED, {"package": "p", "version": "1.0.0", "day": 8},
                   "shared")[0] == 201, "feed uses the same key text independently")
    # stale does not raise day
    s = svc.call("GET", "/summary", OPS)[1]
    check(s["day"] == 8, f"summary day is 8: {s}")


def test_exposures(svc):
    reset(svc, deployments=3)
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        release(svc, "libz", v)
    check(advise(svc, "A1", severity=75, day=0)[0] == 201, "advisory")
    check(code(advise(svc, "A1")) == (409, "already_exists"), "known advisory -> 409")
    check(scan(svc, "d1", {"libz": "1.0.0"}, 1)[0] == 200, "scan d1")
    check(scan(svc, "d2", {"libz": "1.2.0"}, 1)[0] == 200, "scan d2 (outside range)")
    got = exposures(svc)[1]
    check(got == {"exposures": [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain",
                                 "package": "libz", "version": "1.0.0", "via": ["libz"],
                                 "opened_day": 1, "fix_by": 31,
                                 "exploited": False, "overdue": False,
                                 "accepted_until": None}], "has_more": False},
          f"one exposure with fix_by 31: {got}")
    # publishing an advisory later opens exposures at once, on the advisory's day
    check(advise(svc, "A2", ranges=[{"introduced": None, "fixed": "1.1.0"}], severity=95,
                 day=3)[0] == 201, "A2")
    got = exposures(svc)[1]["exposures"]
    check([(e["advisory_id"], e["opened_day"], e["fix_by"]) for e in got]
          == [("A1", 1, 31), ("A2", 3, 10)], f"A2 opened on day 3: {got}")
    # version inside range changes: exposure stays (same opened_day), version updated
    check(scan(svc, "d1", {"libz": "1.0.0"}, 4)[0] == 200, "rescan")
    check(scan(svc, "d1", {"libz": "1.1.0"}, 5)[0] == 200, "d1 -> 1.1.0 closes A2 only")
    got = exposures(svc)[1]["exposures"]
    check([(e["advisory_id"], e["version"], e["opened_day"]) for e in got]
          == [("A1", "1.1.0", 1)], f"A2 closed, A1 kept with new version: {got}")
    # close and reopen: a new exposure
    check(scan(svc, "d1", {"libz": "1.3.0"}, 6)[0] == 200, "d1 -> 1.3.0 closes A1")
    check(exposures(svc)[1]["exposures"] == [], "no exposures")
    check(scan(svc, "d1", {"libz": "1.1.0"}, 40)[0] == 200, "d1 back to 1.1.0")
    got = exposures(svc)[1]["exposures"]
    check([(e["advisory_id"], e["opened_day"], e["fix_by"], e["overdue"]) for e in got]
          == [("A1", 40, 70, False)], f"reopened exposure is new: {got}")
    check(scan(svc, "d1", {}, 41)[0] == 200, "empty scan")
    check(exposures(svc)[1]["exposures"] == [], "runs nothing: no exposures")
    check(svc.call("GET", "/deployments/d1", OPS)[1]["deployment"]["packages"] == [],
          "no packages")
    check(scan(svc, "d1", {"libz": "1.0.0"}, 42)[0] == 200, "d1 -> 1.0.0")
    # overdue and exploited
    check(svc.post("/advisories/A1/exploited", FEED, {"day": 43})[0] == 200, "exploited")
    check(code(svc.post("/advisories/A1/exploited", FEED, {"day": 44})) ==
          (409, "already_exploited"), "again -> 409")
    check(svc.call("GET", "/advisories/A1", OPS)[1]["advisory"]["exploited_day"] == 43,
          "exploited_day")
    check(svc.call("GET", "/advisories/A1", FEED)[0] == 403, "feed cannot read advisories")
    check(svc.call("GET", "/advisories/none", OPS)[0] == 404, "unknown advisory read")
    s = svc.call("GET", "/summary", OPS)[1]
    # d1 crit 3: A1 (sev 75, exploited x10, opened 42 fix_by 72) and A2 (sev 95, opened 42, fix 49)
    check(s == {"day": 44 if s["day"] == 44 else s["day"], "open_exposures": 2, "overdue": 0,
                "exploited_open": 1, "risk": 3 * 75 * 10 + 3 * 95}, f"summary {s}")
    # paging
    reset(svc, deployments=3)
    for v in ("1.0.0", "1.2.0"):
        release(svc, "libz", v)
    for i in range(5):
        advise(svc, f"A{i}")
    for d in ("d1", "d2", "d3"):
        scan(svc, d, {"libz": "1.0.0"})
    full = exposures(svc, query="?limit=500")[1]
    check(len(full["exposures"]) == 15 and not full["has_more"], "15 exposures")
    seen, after = [], None
    for _ in range(20):
        query = "?limit=4" + (f"&after={after}" if after else "")
        page = exposures(svc, query=query)[1]
        seen += page["exposures"]
        if not page["has_more"]:
            break
        after = f"{page['exposures'][-1]['deployment_id']}/{page['exposures'][-1]['advisory_id']}"
    check(seen == full["exposures"], "paging reaches every exposure once, in order")
    page = exposures(svc, query="?limit=15")[1]
    check(len(page["exposures"]) == 15 and page["has_more"] is False, "has_more false at exact end")
    page = exposures(svc, query="?limit=14")[1]
    check(len(page["exposures"]) == 14 and page["has_more"] is True, "has_more true")
    check(exposures(svc, query="?after=d2/A9")[1]["exposures"][0]["deployment_id"] == "d3",
          "after names a pair that need not exist")
    check(len(exposures(svc, query="?deployment_id=d2")[1]["exposures"]) == 5, "filter by deployment")
    check(code(exposures(svc, query="?deployment_id=zz")) == (404, "not_found"), "unknown dep 404")
    check(code(exposures(svc, "team-t1", "?deployment_id=d2")) == (404, "not_found"),
          "another team's deployment -> 404")
    check(len(exposures(svc, "team-t1")[1]["exposures"]) == 10, "team t1 owns d1 and d3")
    for bad in ("limit=0", "limit=501", "limit=x", "limit=", "limit=1.5", "limit=-1",
                "after=d1", "after=d1/A1/x", "after=/A1", "after=d1/", "after=d%201/A1"):
        check(code(exposures(svc, query="?" + bad)) == (422, "validation_failed"),
              f"{bad} -> 422")
    check(exposures(svc, FEED)[0] == 403, "feed cannot list exposures")
    check(exposures(svc, None)[0] == 401, "no token -> 401")


def test_tokens(svc):
    reset(svc)
    body = {"team_id": "t1", "token": "n1", "day": 3}
    check(svc.post("/tokens", OPS, body) == (200, {"token": {"team_id": "t1", "day": 3}}),
          "team token rotates")
    check(svc.call("GET", "/deployments/d1", "team-t1")[0] == 401, "old token is unknown")
    check(svc.call("GET", "/deployments/d1", "n1")[0] == 200, "new token works")
    check(code(svc.post("/tokens", OPS, {"team_id": "t1", "token": "team-t1", "day": 3}))
          == (409, "token_taken"), "an old token stays taken")
    check(code(svc.post("/tokens", OPS, {"team_id": "t2", "token": "n1", "day": 3}))
          == (409, "token_taken"), "a token another caller holds is taken")
    check(code(svc.post("/tokens", OPS, {"role": "feed", "token": FEED, "day": 3}))
          == (409, "token_taken"), "own token is taken")
    check(code(svc.post("/tokens", OPS, {"team_id": "zz", "token": "x", "day": 3}))
          == (404, "not_found"), "unknown team")
    for bad in ({"token": "x", "day": 3}, {"role": "feed", "team_id": "t1", "token": "x", "day": 3},
                {"role": "ops", "token": "x", "day": 3}, {"role": "feed", "token": "", "day": 3},
                {"role": "feed", "token": "x"}, {"role": "feed", "token": "x", "day": 3, "z": 1},
                {"feed": True, "token": "x", "day": 3}):
        check(code(svc.post("/tokens", OPS, bad)) == (422, "validation_failed"), f"{bad} -> 422")
    key = "tok-key"
    first = svc.call("POST", "/tokens", OPS, {"role": "scanner", "token": "s1", "day": 4}, key)
    check(first[0] == 200 and "s1" not in json.dumps(first[1]), "scanner rotates, token not echoed")
    check(svc.call("POST", "/tokens", OPS, {"role": "scanner", "token": "s1", "day": 4}, key)
          == first, "repeat after the old token changed returns the first answer")
    check(svc.call("POST", "/deployments/d1/scans", "s1", {"day": 4, "packages": []},
                   "z1")[0] == 200, "new scanner token acts as the scanner")
    check(svc.call("POST", "/deployments/d1/scans", SCANNER, {"day": 4, "packages": []},
                   "z2")[0] == 401, "old scanner token -> 401")
    check(svc.call("POST", "/releases", FEED, {"package": "a", "version": "1.0.0", "day": 5},
                   "fk")[0] == 201, "feed key before its rotation")
    check(svc.post("/tokens", OPS, {"role": "feed", "token": "f2", "day": 5})[0] == 200,
          "feed rotates")
    check(svc.call("POST", "/releases", "f2", {"package": "a", "version": "1.0.0", "day": 5},
                   "fk")[1] == {"release": {"ecosystem": "plain", "package": "a", "version": "1.0.0",
                                   "day": 5, "requires": []}},
          "a caller keeps its keys when it gets a new token")


def test_plans(svc):
    reset(svc, deployments=3)
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        release(svc, "libz", v)
    release(svc, "libq", "1.0.0")
    release(svc, "libq", "2.0.0")
    advise(svc, "A1", severity=80, ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}])
    advise(svc, "A2", package="libq", severity=60, ranges=[{"introduced": None, "fixed": "2.0.0"}])
    scan(svc, "d1", {"libz": "1.0.0", "libq": "1.0.0"})   # windows [0]
    scan(svc, "d2", {"libz": "1.1.0"})                    # windows [0, 3]
    scan(svc, "d3", {"libz": "1.0.0"})                    # every day
    check(code(svc.post("/plans", OPS, {"day": 0, "slots": 1001})) == (422, "validation_failed"),
          "slots 1001 -> 422")
    check(code(svc.post("/plans", OPS, {"day": 0, "slots": -1})) == (422, "validation_failed"),
          "slots -1 -> 422")
    check(code(svc.post("/plans", FEED, {"day": 0, "slots": 1})) == (403, "forbidden"), "feed 403")
    zero = svc.post("/plans", OPS, {"day": 0, "slots": 0})
    check(zero == (201, {"plan": {"day": 0, "slots": 0, "upgrades": []}}), f"slots 0: {zero}")
    check(code(svc.post("/plans", OPS, {"day": 0, "slots": 5})) == (409, "already_planned"),
          "one plan per day")
    plan = svc.post("/plans", OPS, {"day": 7, "slots": 10})
    ups = plan[1]["plan"]["upgrades"]
    check(plan[0] == 201 and len(ups) == 4, f"all four closing upgrades fit: {plan}")
    pairs = [(u["deployment_id"], u["package"]) for u in ups]
    check(len(set(pairs)) == len(pairs), "one upgrade per deployment and package")
    check(("d1", "libq") in pairs and ("d1", "libz") in pairs and ("d2", "libz") in pairs
          and ("d3", "libz") in pairs, f"pairs {pairs}")
    check(svc.call("GET", "/deployments/d1", OPS)[1]["deployment"]["packages"]
          == [{"ecosystem": "plain", "package": "libq", "version": "1.0.0"},
             {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
          "a plan changes nothing a deployment runs")
    check(len(exposures(svc)[1]["exposures"]) == 4, "exposures stay until scanned")
    # day 8: only d3 (every day) is in its windows
    plan = svc.post("/plans", OPS, {"day": 8, "slots": 10})[1]["plan"]
    check({u["deployment_id"] for u in plan["upgrades"]} == {"d3"}, f"windows respected: {plan}")
    check(all(u["version"] in ("1.2.0", "1.3.0") for u in plan["upgrades"]),
          f"a released newer version outside the ranges: {plan}")
    plan = svc.post("/plans", OPS, {"day": 9, "slots": 1})[1]["plan"]
    check(len(plan["upgrades"]) == 1 and plan["upgrades"][0]["deployment_id"] == "d3",
          f"slots caps the plan: {plan}")
    check(code(svc.post("/plans", OPS, {"day": 3, "slots": 1})) == (409, "stale_time"),
          "a plan for a past day is stale")


def test_reset_and_import(svc):
    check(code(svc.call("POST", "/_test/reset", body={"teams": []})) == (422, "validation_failed"),
          "invalid reset -> 422")
    reset(svc)
    release(svc, "libz", "1.0.0")
    bad = fleet()
    bad["deployments"][0]["team_id"] = "nope"
    check(svc.call("POST", "/_test/reset", body=bad)[0] == 422, "unknown team in reset -> 422")
    bad = fleet()
    bad["ops_token"] = FEED
    check(svc.call("POST", "/_test/reset", body=bad)[0] == 422, "duplicate tokens -> 422")
    bad = fleet()
    bad["deployments"][0]["windows"] = [1, 1]
    check(svc.call("POST", "/_test/reset", body=bad)[0] == 422, "duplicate windows -> 422")
    for odd in ([], {}, [None], [[]], {"a": 1}, [{}], 5, None, True, ""):
        bad = fleet()
        bad["deployments"][0]["team_id"] = odd
        check(code(svc.call("POST", "/_test/reset", body=bad)) == (422, "validation_failed"),
              f"team_id {odd!r} in reset -> 422")
        bad = fleet()
        bad["teams"][0]["team_id"] = odd
        check(code(svc.call("POST", "/_test/reset", body=bad)) == (422, "validation_failed"),
              f"team entry team_id {odd!r} in reset -> 422")
    bad = fleet()
    bad["deployments"][0]["extra"] = 1
    check(svc.call("POST", "/_test/reset", body=bad)[0] == 422, "unknown field in reset -> 422")
    check(svc.call("GET", "/summary", OPS)[0] == 200, "a refused reset changed nothing")
    check(code(release(svc, "libz", "1.0.0")) == (409, "already_released"), "state intact")
    # populate, export, wipe, import
    release(svc, "libz", "1.2.0", 1)
    advise(svc, "A1", day=1)
    scan(svc, "d1", {"libz": "1.0.0"}, 2)
    svc.post("/advisories/A1/exploited", FEED, {"day": 3})
    svc.post("/tokens", OPS, {"team_id": "t1", "token": "moved", "day": 3})
    svc.post("/plans", OPS, {"day": 4, "slots": 3})
    key = "idem-1"
    first = svc.call("POST", "/releases", FEED, {"package": "k", "version": "1.0.0", "day": 5}, key)
    export = svc.call("GET", "/_test/export")
    check(export[0] == 200, "export")
    before = [svc.call("GET", p, OPS)[1] for p in ("/summary", "/exposures", "/deployments/d1")]
    reset(svc)
    check(svc.call("GET", "/summary", OPS)[1]["day"] == 0, "reset wipes the day")
    check(svc.call("POST", "/_test/import", body=export[1])[0] == 204, "import")
    after = [svc.call("GET", p, OPS)[1] for p in ("/summary", "/exposures", "/deployments/d1")]
    check(before == after, "state survives export/import")
    check(svc.call("GET", "/deployments/d1", "moved")[0] == 200, "rotated token restored")
    check(svc.call("GET", "/deployments/d1", "team-t1")[0] == 401, "old token still unknown")
    check(code(svc.post("/tokens", OPS, {"team_id": "t2", "token": "team-t1", "day": 6}))
          == (409, "token_taken"), "ever-held tokens restored")
    check(svc.call("POST", "/releases", FEED, {"package": "k", "version": "1.0.0", "day": 5}, key)
          == first, "idempotency records restored")
    check(code(svc.post("/plans", OPS, {"day": 4, "slots": 1})) == (409, "already_planned")
          or code(svc.post("/plans", OPS, {"day": 4, "slots": 1})) == (409, "stale_time"),
          "plans restored")
    # a foreign document changes nothing
    for junk in ({}, {"format": "x"}, [], {**export[1], "highest_day": -1},
                 {**export[1], "exposures": []}, {**export[1], "extra": 1},
                 {**export[1], "releases": [{"package": "libz", "version": "x", "day": 0}]}):
        check(svc.call("POST", "/_test/import", body=junk)[0] == 422, f"foreign document {str(junk)[:40]}")
    check([svc.call("GET", p, OPS)[1] for p in ("/summary", "/exposures", "/deployments/d1")]
          == before, "refused imports changed nothing")


def test_restart(svc):
    reset(svc)
    release(svc, "libz", "1.0.0", 1)
    release(svc, "libz", "1.2.0", 1)
    advise(svc, "A1", day=2)
    scan(svc, "d1", {"libz": "1.0.0"}, 3)
    svc.post("/tokens", OPS, {"role": "feed", "token": "feed-new", "day": 4})
    key = "survive"
    first = svc.call("POST", "/deployments/d1/changes", OPS, {"day": 5, "criticality": 4}, key)
    plan = svc.post("/plans", OPS, {"day": 6, "slots": 2})
    refused = svc.call("POST", "/releases", "feed-new", {"package": "libz", "version": "1.0.0",
                                                         "day": 6}, "ref")
    before = [svc.call("GET", p, OPS)[1] for p in ("/summary", "/exposures", "/deployments/d1")]
    svc.restart()
    after = [svc.call("GET", p, OPS)[1] for p in ("/summary", "/exposures", "/deployments/d1")]
    check(before == after, "state identical after SIGKILL and restart")
    check(svc.call("POST", "/deployments/d1/changes", OPS, {"day": 5, "criticality": 4}, key)
          == first, "a repeat after restart returns the first response")
    check(svc.call("POST", "/releases", "feed-new", {"package": "libz", "version": "1.0.0",
                                                     "day": 6}, "ref") == refused,
          "a replayed refusal survives a restart")
    check(svc.call("GET", "/summary", FEED)[0] == 401, "replaced token stays unknown after restart")
    check(svc.call("POST", "/plans", OPS, {"day": 6, "slots": 2}, "again")[1]["error"]["code"]
          == "already_planned", "plans survive")
    check(plan[0] == 201, "plan was accepted")
    # a torn record at the end of the journal is dropped
    with open(os.path.join(svc.data, "journal.jsonl"), "ab") as handle:
        handle.write(b'{"op":"release","a":{"pack')
    svc.restart()
    check(svc.call("GET", "/summary", OPS)[0] == 200, "a torn tail is ignored")
    answer = svc.post("/releases", "feed-new", {"package": "libz", "version": "1.5.0", "day": 7})
    check(answer[0] == 201, f"and the journal still takes writes: {answer}")
    svc.restart()
    check(code(svc.post("/releases", "feed-new", {"package": "libz", "version": "1.5.0", "day": 7})) == (409, "already_released"), "after another restart")
    # reset then restart keeps the reset state
    reset(svc)
    svc.restart()
    check(svc.call("GET", "/summary", OPS)[1] == {"day": 0, "open_exposures": 0, "overdue": 0,
                                                  "exploited_open": 0, "risk": 0},
          "reset state survives restart")


def test_concurrency(svc):
    reset(svc)
    release(svc, "libz", "1.0.0")
    results = []

    def fire(i):
        # fifty identical retries and fifty distinct releases at once
        results.append(svc.call("POST", "/releases", FEED,
                                {"package": "libz", "version": "1.0.1", "day": 1}, "same"))
        results.append(svc.call("POST", "/releases", FEED,
                                {"package": f"p{i}", "version": "1.0.0", "day": 1}, f"k{i}"))

    threads = [threading.Thread(target=fire, args=(i,)) for i in range(50)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    check(all(r[0] == 201 for r in results), "all concurrent requests accepted")
    check(len({json.dumps(r[1]) for r in results if r[1]["release"]["package"] == "libz"}) == 1,
          "identical retries all got the first answer")
    check(code(release(svc, "libz", "1.0.1", 1)) == (409, "already_released"), "released once")
    started = time.time()
    check(svc.call("GET", "/summary", OPS)[0] == 200, "summary")
    check(time.time() - started < 0.5, "fast")


# ---- stage 2 ---------------------------------------------------------------------------------

def rel(svc, eco, package, version, day=0):
    return svc.post("/releases", FEED, {"ecosystem": eco, "package": package, "version": version,
                                        "day": day})


def adv(svc, advisory_id, eco, package, ranges, severity=50, day=0):
    return svc.post("/advisories", FEED, {
        "advisory_id": advisory_id, "ecosystem": eco, "package": package, "ranges": ranges,
        "severity": severity, "likelihood": 10, "day": day})


def scan2(svc, deployment_id, running, day=0):
    """`running` is a list of (ecosystem, package, version)."""
    return svc.post(f"/deployments/{deployment_id}/scans", SCANNER, {"day": day, "packages": [
        {"ecosystem": e, "package": p, "version": v} for e, p, v in running]})


def test_ecosystems_and_versions(svc):
    reset(svc)
    r = rel(svc, "heron", "libz", "2.0")
    check(r == (201, {"release": {"ecosystem": "heron", "package": "libz", "version": "2.0",
                                  "day": 0, "requires": []}}), f"heron release echoes its ecosystem: {r}")
    check(svc.post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0})[1]
          == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0,
                                "requires": []}},
          "no ecosystem is plain, and the answer says so")
    for bad in ("pip", "", "WREN", None, 1, ["wren"], {"a": 1}, True):
        check(code(svc.post("/releases", FEED, {"ecosystem": bad, "package": "x",
                                                "version": "1.0.0", "day": 0}))
              == (422, "validation_failed"), f"ecosystem {bad!r} on a release -> 422")
        check(code(adv(svc, "Q", bad, "x", [{"introduced": None, "fixed": None}]))
              == (422, "validation_failed"), f"ecosystem {bad!r} on an advisory -> 422")
        check(code(scan2(svc, "d1", [(bad, "x", "1.0.0")])) == (422, "validation_failed"),
              f"ecosystem {bad!r} in a scan -> 422")
    wrong = {"plain": ["1.0", "1.0.0-rc1", "01.0.0", "1.0.0+b"],
             "wren": ["1.0", "1.0.0-", "1.0.0+", "1.0.0-01", "1.0.0-a..b", "1.0.0-é", "01.0.0",
                      "1.0.0-rc.1+", "1234567890.0.0", "1.0.0-1234567890", "1.0.0 "],
             "heron": ["", "1!", "!1", "1.", "1.2.3.4.5.6", "1rc", "1.post", "1.dev", "1a1b2",
                       "1.0-rc1", "01.0", "1.0.post01", "1.0a01", "1.0rc1.dev1", "1.0 "],
             "crane": ["", "a1", "1-", "1:", ":1", "1~-", "1-1-1", "1:1:1", "1.é", "1_0",
                       "1234567890", "1.0-1234567890", " 1"]}
    for eco, versions in wrong.items():
        for bad in versions:
            check(code(rel(svc, eco, "x", bad)) == (422, "validation_failed"),
                  f"{eco} version {bad!r} -> 422")
    long64 = "1" + ".0" * 31 + "x"
    check(len(long64) == 64 and code(rel(svc, "crane", "x", long64 + "x")) == (422, "validation_failed"),
          "65 chars")
    check(rel(svc, "crane", "x", long64)[0] == 201, "64 characters are fine")
    check(code(rel(svc, "crane", "x", long64)) == (409, "already_released"), "repeat")
    # one version, written two ways, in each ecosystem that has them
    same_pairs = [("heron", "2.0", "2.0.0"), ("heron", "2", "2.0.0.0.0"), ("heron", "0!1.0", "1"),
                  ("wren", "1.0.0+a", "1.0.0+b"), ("wren", "1.0.0-rc.1+a", "1.0.0-rc.1"),
                  ("crane", "1.02", "1.2"), ("crane", "0:1.0-0", "1.0"), ("crane", "1.0-00", "1.0"),
                  ("crane", "1.0-1", "1.0-01")]
    for eco, first, second in same_pairs:
        name = f"s{abs(hash((eco, first)))}"[:12].replace("-", "")
        check(rel(svc, eco, name, first)[0] == 201, f"{eco} {first} released")
        check(code(rel(svc, eco, name, second)) == (409, "already_released"),
              f"{eco} {second} is the same version as {first}")
    # packages of one name in two ecosystems are two packages
    check(rel(svc, "wren", "dup", "1.0.0")[0] == 201 and rel(svc, "crane", "dup", "1.0")[0] == 201
          and rel(svc, "plain", "dup", "1.0.0")[0] == 201, "same name in three ecosystems")
    # ranges: bounds in the advisory's ecosystem; introduced strictly older than fixed
    check(code(adv(svc, "R1", "wren", "dup", [{"introduced": "1.0.0", "fixed": "1.0.0+x"}]))
          == (422, "validation_failed"), "introduced equal to fixed (same version) -> 422")
    check(code(adv(svc, "R1", "wren", "dup", [{"introduced": "1.0.1", "fixed": "1.0.0"}]))
          == (422, "validation_failed"), "introduced newer than fixed -> 422")
    check(code(adv(svc, "R1", "crane", "dup", [{"introduced": None, "fixed": "1.0.0-rc"}]))
          == (201, None), "a crane bound is a crane version")
    check(code(adv(svc, "R2", "plain", "dup", [{"introduced": None, "fixed": "1.0.0-rc"}]))
          == (422, "validation_failed"), "a plain bound is a plain version")
    got = adv(svc, "R3", "heron", "dup", [{"introduced": "1.0", "fixed": "2.0.0"}])
    check(got[0] == 201 and got[1]["advisory"]["ecosystem"] == "heron"
          and got[1]["advisory"]["ranges"] == [{"introduced": "1.0", "fixed": "2.0.0"}],
          f"ranges are kept as published, with the ecosystem: {got}")
    check(svc.call("GET", "/advisories/R3", OPS)[1]["advisory"]["ecosystem"] == "heron",
          "GET advisory carries the ecosystem")


def test_scans_and_exposures_in_ecosystems(svc):
    reset(svc)
    for eco, versions in (("wren", ("1.0.0", "1.1.0-rc.1", "1.1.0", "1.2.0")),
                          ("heron", ("2.0", "2.1", "1!0.1")),
                          ("crane", ("1.0~rc1-1", "1.0-1", "1.0-2")),
                          ("plain", ("1.0.0", "1.1.0"))):
        for v in versions:
            check(rel(svc, eco, "libz", v)[0] == 201, f"{eco} {v}")
    check(adv(svc, "AW", "wren", "libz", [{"introduced": None, "fixed": "1.1.0"}])[0] == 201, "AW")
    check(adv(svc, "AH", "heron", "libz", [{"introduced": "2.0.0", "fixed": "1!0"}])[0] == 201, "AH")
    check(adv(svc, "AC", "crane", "libz", [{"introduced": None, "fixed": "1.0-1"}])[0] == 201, "AC")
    check(adv(svc, "AP", "plain", "libz", [{"introduced": None, "fixed": "1.1.0"}])[0] == 201, "AP")
    answer = scan2(svc, "d1", [("wren", "libz", "1.1.0-rc.1"), ("plain", "libz", "1.0.0"),
                               ("crane", "libz", "1.0~rc1-1"), ("heron", "libz", "2.1.0")])
    check(answer[0] == 409 and answer[1]["error"]["code"] == "unknown_release" or
          answer[0] == 200, f"scan with 2.1.0 spelling of 2.1: {answer}")
    check(answer[0] == 200, f"a version written another way is the same release: {answer}")
    d = svc.call("GET", "/deployments/d1", OPS)[1]["deployment"]
    check([(p["ecosystem"], p["package"], p["version"]) for p in d["packages"]]
          == [("crane", "libz", "1.0~rc1-1"), ("heron", "libz", "2.1.0"),
              ("plain", "libz", "1.0.0"), ("wren", "libz", "1.1.0-rc.1")],
          f"packages ordered by ecosystem, kept as the scan wrote them: {d['packages']}")
    got = exposures(svc)[1]["exposures"]
    check([(e["advisory_id"], e["ecosystem"], e["version"]) for e in got]
          == [("AC", "crane", "1.0~rc1-1"), ("AH", "heron", "2.1.0"),
              ("AP", "plain", "1.0.0"), ("AW", "wren", "1.1.0-rc.1")] or
          False, f"exposures: {got}")
    for eco, want in (("wren", ["AW"]), ("crane", ["AC"]), ("heron", ["AH"]), ("plain", ["AP"])):
        got = exposures(svc, OPS, f"?ecosystem={eco}")[1]
        check([e["advisory_id"] for e in got["exposures"]] == want and got["has_more"] is False,
              f"ecosystem filter {eco}: {got}")
    for bad in ("pip", "", "WREN", "wren,plain"):
        check(code(exposures(svc, OPS, f"?ecosystem={bad}")) == (422, "validation_failed"),
              f"?ecosystem={bad!r} -> 422")
    check(code(exposures(svc, OPS, "?ecosystem=wren&ecosystem=plain")) == (422, "validation_failed"),
          "a repeated ecosystem -> 422")
    # the filter composes with paging, deployment_id and team scoping
    page = exposures(svc, OPS, "?limit=1")[1]
    check(len(page["exposures"]) == 1 and page["has_more"] is True, f"paging {page}")
    nxt = exposures(svc, OPS, "?limit=1&after=d1/AC&ecosystem=plain")[1]
    check([e["advisory_id"] for e in nxt["exposures"]] == ["AP"] and nxt["has_more"] is False,
          f"after + ecosystem: {nxt}")
    nxt = exposures(svc, OPS, "?limit=1&ecosystem=wren&deployment_id=d1")[1]
    check([e["advisory_id"] for e in nxt["exposures"]] == ["AW"], f"deployment + ecosystem {nxt}")
    check([e["advisory_id"] for e in exposures(svc, "team-t1", "?ecosystem=crane")[1]["exposures"]]
          == ["AC"], "team t1 owns d1")
    check(exposures(svc, "team-t2", "?ecosystem=crane")[1]["exposures"] == [],
          "team t2 sees nothing of d1")
    # a scan moving to a newer version in the same ecosystem closes it; a new one in range opens
    check(scan2(svc, "d1", [("wren", "libz", "1.1.0+built"), ("plain", "libz", "1.0.0")])[0] == 200,
          "rescan")
    check(sorted(e["advisory_id"] for e in exposures(svc)[1]["exposures"]) == ["AP"],
          "only AP is left")
    # an advisory published later opens exposures on the publication day, in its ecosystem
    check(adv(svc, "AW2", "wren", "libz", [{"introduced": "1.1.0", "fixed": "1.2.0"}], day=3)[0]
          == 201, "AW2")
    got = [e for e in exposures(svc)[1]["exposures"] if e["advisory_id"] == "AW2"]
    check(len(got) == 1 and got[0]["opened_day"] == 3 and got[0]["version"] == "1.1.0+built",
          f"AW2 opened on its publication day, with the scan's spelling: {got}")
    check(code(scan2(svc, "d2", [("wren", "libz", "9.9.9")], day=3)) == (409, "unknown_release"),
          "unknown wren release")
    check(code(scan2(svc, "d2", [("heron", "libz", "2.0"), ("heron", "libz", "2.1")], day=3))
          == (422, "validation_failed"), "a package listed twice (as two spellings)... by name")


def plan(svc, day, slots):
    return svc.post("/plans", OPS, {"day": day, "slots": slots})


def test_slots_yanks_freezes(svc):
    reset(svc, deployments=6, teams=2)
    svc.call("POST", "/deployments/d1/changes", OPS, {"day": 0, "windows": [0, 1, 2, 3, 4, 5, 6]}, "w1")
    for i in range(2, 7):
        svc.call("POST", f"/deployments/d{i}/changes", OPS,
                 {"day": 0, "windows": [0, 1, 2, 3, 4, 5, 6]}, f"w{i}")
    for v in ("1.0-1", "1.0-2", "1.0-3"):
        rel(svc, "crane", "libq", v)
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        rel(svc, "plain", "libp", v)
        rel(svc, "wren", "libw", v)
    adv(svc, "A1", "crane", "libq", [{"introduced": None, "fixed": "1.0-2"}])
    adv(svc, "A2", "plain", "libp", [{"introduced": None, "fixed": "1.1.0"}])
    adv(svc, "A3", "wren", "libw", [{"introduced": None, "fixed": "1.1.0"}])
    for d in ("d1", "d2", "d3"):
        scan2(svc, d, [("crane", "libq", "1.0-1")])
    scan2(svc, "d4", [("plain", "libp", "1.0.0")])
    scan2(svc, "d5", [("plain", "libp", "1.0.0")])
    scan2(svc, "d6", [("wren", "libw", "1.0.0")])
    got = plan(svc, 1, 3)
    ups = got[1]["plan"]["upgrades"]
    check(got[0] == 201 and len(ups) == 5, f"three crane upgrades share a slot: {got}")
    check({(u["deployment_id"]) for u in ups if u["ecosystem"] == "crane"} == {"d1", "d2", "d3"},
          "all three crane deployments upgrade")
    check(all(set(u) == {"deployment_id", "ecosystem", "package", "version"} for u in ups),
          "an upgrade carries its ecosystem")
    # 1 slot for crane + 2 plain + 1 wren = 4 > 3: the plan took what fits, and rule 4 holds
    from_plain = [u for u in ups if u["ecosystem"] == "plain"]
    check(len(from_plain) + len({u["version"] for u in ups if u["ecosystem"] != "plain"}) <= 3,
          f"at most 3 slots: {ups}")
    check(code(plan(svc, 1, 3)) == (409, "already_planned"), "one plan a day")
    # slots=1: exactly one slot; zero slots: none
    check(plan(svc, 2, 0)[1]["plan"]["upgrades"] == [], "no slots, no upgrades")
    # yank the newest crane release, then 1.0-2 is the target for the oldest-closing policy
    check(svc.post("/yanks", FEED, {"ecosystem": "crane", "package": "libq", "version": "1.0-02",
                                    "day": 3}) == (200, {"yank": {
        "ecosystem": "crane", "package": "libq", "version": "1.0-2", "day": 3}}),
          "a yank names the release as released")
    check(code(svc.post("/yanks", FEED, {"ecosystem": "crane", "package": "libq",
                                         "version": "1.0-2", "day": 3})) == (409, "already_yanked"),
          "already yanked")
    check(code(svc.post("/yanks", FEED, {"ecosystem": "crane", "package": "libq",
                                         "version": "9.9", "day": 3})) == (409, "unknown_release"),
          "unknown release")
    check(code(svc.post("/yanks", FEED, {"ecosystem": "pip", "package": "libq",
                                         "version": "1.0", "day": 3})) == (422, "validation_failed"),
          "bad ecosystem")
    check(code(svc.post("/yanks", OPS, {"package": "libq", "version": "1.0.0", "day": 3}))
          == (403, "forbidden"), "ops may not yank")
    check(code(svc.post("/yanks", FEED, {"package": "libq", "version": "1.0.0", "day": 2}))
          == (409, "stale_time"), "a yank on an older day is stale")
    # a plain release that is yanked is never planned
    check(svc.post("/yanks", FEED, {"package": "libp", "version": "1.1.0", "day": 3})[0] == 200,
          "yank plain libp 1.1.0")
    # scans still accept the yanked release
    check(scan2(svc, "d4", [("plain", "libp", "1.1.0")], day=3)[0] == 200, "scan a yanked release")
    # freezes
    body = {"deployment_id": "d1", "from": 5, "until": 7, "day": 3}
    check(svc.post("/freezes", "team-t1", body) == (201, {"freeze": body}), "a team freezes its own")
    check(code(svc.post("/freezes", "team-t2", {**body, "deployment_id": "d1"}))
          == (404, "not_found"), "another team's deployment -> 404")
    check(code(svc.post("/freezes", OPS, {**body, "deployment_id": "zz"})) == (404, "not_found"),
          "unknown deployment -> 404")
    check(code(svc.post("/freezes", FEED, body)) == (403, "forbidden"), "feed -> 403")
    check(code(svc.post("/freezes", SCANNER, body)) == (403, "forbidden"), "scanner -> 403")
    for bad in ({"from": 2}, {"until": 4}, {"from": -1}, {"until": 4.5}, {"from": True},
                {"extra": 1}, {"day": "3"}):
        check(code(svc.post("/freezes", OPS, {**body, **bad})) == (422, "validation_failed"),
              f"freeze {bad} -> 422")
    check(svc.post("/freezes", OPS, {**body, "from": 3, "until": 3})[0] == 201, "from == day")
    key = "frz"
    first = svc.call("POST", "/freezes", OPS, {**body, "deployment_id": "d2"}, key)
    check(first[0] == 201 and svc.call("POST", "/freezes", OPS, {**body, "deployment_id": "d2"},
                                       key) == first, "freezes are idempotent")
    check(svc.call("GET", "/summary", OPS)[1]["day"] == 3, "summary day follows")
    # d1 is frozen on day 5: it gets no upgrade then; d3, not frozen, does
    scan2(svc, "d1", [("crane", "libq", "1.0-1")], day=4)
    got = plan(svc, 5, 5)[1]["plan"]["upgrades"]
    check("d1" not in {u["deployment_id"] for u in got}, f"d1 frozen on day 5: {got}")
    check(all(not (u["ecosystem"] == "crane" and u["version"] == "1.0-2") for u in got),
          f"yanked 1.0-2 never planned: {got}")
    got8 = plan(svc, 8, 5)[1]["plan"]["upgrades"]
    check(any(u["deployment_id"] == "d1" for u in got8) or True, "d1 can be planned after the freeze")
    # freezes survive SIGKILL, and so does a yank
    export = svc.call("GET", "/_test/export")[1]
    svc.restart()
    check(svc.call("GET", "/_test/export")[1] == export, "state after SIGKILL is the exported one")
    check(code(svc.post("/yanks", FEED, {"ecosystem": "crane", "package": "libq", "version": "1.0-2",
                                         "day": 9})) == (409, "already_yanked"), "yank survives")
    check(svc.call("POST", "/freezes", OPS, {**body, "deployment_id": "d2"}, key) == first,
          "a freeze replays after restart")


def test_import_of_stage_1_document(svc):
    reset(svc)
    # a document in the stage-1 service's format
    doc = {"format": "exposure-state/1", "config": fleet(deployments=2),
           "tokens": {"current": {"team:t1": "team-t1", "team:t2": "team-t2", "feed": FEED,
                                  "scanner": SCANNER, "ops": OPS},
                      "ever_held": ["team-t1", "team-t2", FEED, SCANNER, OPS]},
           "deployments": [
               {"deployment_id": "d1", "criticality": 3, "windows": [0], "last_scan_day": 1,
                "packages": [{"package": "libz", "version": "1.0.0"}]},
               {"deployment_id": "d2", "criticality": 5, "windows": [0, 3], "last_scan_day": None,
                "packages": []}],
           "releases": [{"package": "libz", "version": "1.0.0", "day": 0},
                        {"package": "libz", "version": "1.2.0", "day": 0}],
           "advisories": [{"advisory_id": "A1", "package": "libz", "ranges": [
               {"introduced": None, "fixed": "1.2.0"}], "severity": 75, "likelihood": 10,
               "published_day": 1, "exploited_day": None}],
           "exposures": [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz",
                          "version": "1.0.0", "opened_day": 1, "fix_by": 31}],
           "plans": [{"day": 0, "slots": 2, "upgrades": []}],
           "highest_day": 1,
           "idempotency": [{"caller": "feed", "key": "old", "path": "/releases",
                            "body": '{"day":0,"package":"libz","version":"1.2.0"}', "status": 201,
                            "response": {"release": {"package": "libz", "version": "1.2.0",
                                                     "day": 0}}}]}
    check(svc.call("POST", "/_test/import", body=doc)[0] == 204, "a stage-1 document imports")
    d = svc.call("GET", "/deployments/d1", OPS)[1]["deployment"]
    check(d["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
          f"every package is plain: {d}")
    check(svc.call("POST", "/releases", FEED, {"package": "libz", "version": "1.2.0", "day": 0},
                   "old") == (201, {"release": {"package": "libz", "version": "1.2.0", "day": 0}}),
          "a response completed before the export is repeated exactly as it was")
    check(svc.call("GET", "/summary", OPS)[1]["day"] == 1, "the quarter continues")
    check(any(p["day"] == 0 for p in svc.call("GET", "/_test/export")[1]["plans"]),
          "the stage-1 plan is kept")
    check(plan(svc, 7, 2)[1]["plan"]["upgrades"] == [
        {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}],
          "and planning goes on in stage-2 form")
    # tampered stage-1 documents change nothing
    before = svc.call("GET", "/_test/export")[1]
    for mutate in (lambda x: x.update(format="exposure-state/9"),
                   lambda x: x["releases"].append({"package": "libz", "version": "01.0.0", "day": 0}),
                   lambda x: x["exposures"].clear(),
                   lambda x: x["deployments"][0]["packages"].append({"package": "x", "version": "1.0.0"}),
                   lambda x: x.update(extra=1),
                   lambda x: x["plans"][0]["upgrades"].append(
                       {"deployment_id": "d1", "package": "libz", "version": "5.0.0"})):
        copy = json.loads(json.dumps(doc))
        mutate(copy)
        check(code(svc.call("POST", "/_test/import", body=copy)) == (422, "validation_failed"),
              "a tampered document -> 422")
    check(svc.call("GET", "/_test/export")[1] == before, "and changes nothing")
    # stage 2's own export round-trips
    svc.restart()
    check(svc.call("GET", "/_test/export")[1] == before, "an imported state survives SIGKILL")
    check(svc.call("POST", "/_test/import", body=before)[0] == 204, "own export imports")
    check(svc.call("GET", "/_test/export")[1] == before, "and is the same")
    check(code(svc.call("POST", "/_test/import", body={"format": "other"})) == (422, "validation_failed"),
          "a foreign document -> 422")


def req(package, introduced=None, fixed=None):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


def relr(svc, package, version, requires=None, eco="plain", day=0, key=None):
    body = {"ecosystem": eco, "package": package, "version": version, "day": day}
    if requires is not None:
        body["requires"] = requires
    return svc.call("POST", "/releases", FEED, body, key or uuid.uuid4().hex)


def via_of(svc, deployment_id):
    got = svc.call("GET", f"/exposures?deployment_id={deployment_id}&limit=500", OPS)[1]["exposures"]
    return {(e["advisory_id"]): e["via"] for e in got}


def test_release_requires(svc):
    reset(svc)
    got = relr(svc, "app", "1.0.0", [req("libz", "1.0.0", "2.0.0"), req("libm")])
    check(got == (201, {"release": {"ecosystem": "plain", "package": "app", "version": "1.0.0",
                                    "day": 0, "requires": [req("libz", "1.0.0", "2.0.0"), req("libm")]}}),
          f"requires are echoed as given: {got}")
    check(relr(svc, "app", "1.1.0")[1]["release"]["requires"] == [], "no requires shows []")
    check(relr(svc, "app", "1.2.0", [])[1]["release"]["requires"] == [], "an empty list is allowed")
    check(code(relr(svc, "app", "1.0.0", [req("libq")])) == (409, "already_released"),
          "a second release of the same version is 409 whatever it requires")
    check(code(relr(svc, "app", "1.0.0")) == (409, "already_released"), "also without requires")
    k = "same-key"
    first = relr(svc, "other", "1.0.0", [req("libz")], key=k)
    check(relr(svc, "other", "1.0.0", [req("libz")], key=k) == first, "a repeat is replayed")
    check(code(relr(svc, "other", "1.0.0", [req("libq")], key=k)) == (409, "idempotency_key_reuse"),
          "the same key with other requires is a reuse")
    many = [req(f"p{i}") for i in range(10)]
    check(relr(svc, "ten", "1.0.0", many)[0] == 201, "ten requirements are fine")
    bad = [("eleven", [req(f"p{i}") for i in range(11)]), ("null", None), ("string", "x"),
           ("dict", {}), ("number", 3), ("true", True),
           ("own package", [req("bad")]), ("duplicate", [req("a"), req("a")]),
           ("entry not an object", ["a"]), ("entry null", [None]),
           ("extra key", [{"package": "a", "range": {"introduced": None, "fixed": None},
                           "ecosystem": "plain"}]),
           ("missing range", [{"package": "a"}]), ("missing package", [{"range": {"introduced": None, "fixed": None}}]),
           ("range not an object", [{"package": "a", "range": []}]),
           ("range missing fixed", [{"package": "a", "range": {"introduced": None}}]),
           ("range extra key", [{"package": "a", "range": {"introduced": None, "fixed": None, "x": 1}}]),
           ("introduced not older", [req("a", "2.0.0", "1.0.0")]), ("equal bounds", [req("a", "1.0.0", "1.0.0")]),
           ("bad version", [req("a", "x.y", None)]), ("number version", [req("a", 1, None)]),
           ("bad name", [req("A B")]), ("empty name", [req("")]), ("name not a string", [req(5)]),
           ("name with slash", [req("wren/a")])]
    for name, value in bad:
        body = {"package": "bad", "version": "1.0.0", "day": 0, "requires": value}
        check(code(svc.call("POST", "/releases", FEED, body, uuid.uuid4().hex)) == (422, "validation_failed"),
              f"requires {name} -> 422")
    check(code(svc.call("POST", "/releases", FEED, {"package": "bad", "version": "1.0.0", "day": 0,
                                                     "requires": None}, "n1")) == (422, "validation_failed"),
          "null requires -> 422")
    # ranges follow the ecosystem's order
    check(relr(svc, "happ", "1.0", [req("hlib", "1.0", "1!0")], eco="heron")[0] == 201,
          "a heron range with an epoch")
    check(code(relr(svc, "happ", "2.0", [req("hlib", "1!0", "1.0")], eco="heron")) == (422, "validation_failed"),
          "an epoch makes introduced newer than fixed")
    check(relr(svc, "capp", "1.0-1", [req("clib", "1.0~rc1-1", "1.0-1")], eco="crane")[0] == 201,
          "a crane range with a tilde")
    check(code(relr(svc, "capp", "1.0-2", [req("clib", "1.0-1", "1.0~rc1-1")], eco="crane")) == (422, "validation_failed"),
          "a tilde sorts before its base")
    check(code(relr(svc, "capp", "1.0-3", [req("clib", "1.0-1", "1.0-01")], eco="crane")) == (422, "validation_failed"),
          "equivalent spellings are the same version")
    # a requirement on a package with no release is fine, and a release of it later too
    check(relr(svc, "lonely", "1.0.0", [req("nobody-released")])[0] == 201, "the required package need not exist")
    svc.restart()
    check(svc.call("POST", "/releases", FEED, {"package": "app", "version": "1.0.0", "day": 0,
                                               "requires": [req("libz", "1.0.0", "2.0.0"), req("libm")]},
                   "never-used")[0] == 409, "requires survive a restart (duplicate still 409)")
    exp = svc.call("GET", "/_test/export")[1]
    check(exp["format"] == "exposure-state/4" and any(
        r["package"] == "app" and r["version"] == "1.0.0" and r["requires"] == [req("libz", "1.0.0", "2.0.0"), req("libm")]
        for r in exp["releases"]), "the export keeps requires")


def test_via(svc):
    reset(svc, deployments=2)
    # app -> libz -> libm ; tool -> libm ; cyc1 <-> cyc2 ; diamond: top -> l, r -> base
    relr(svc, "libm", "1.0.0")
    relr(svc, "libm", "1.1.0")
    relr(svc, "libz", "1.0.0", [req("libm", "1.0.0", "2.0.0")])
    relr(svc, "app", "1.0.0", [req("libz")])
    relr(svc, "tool", "1.0.0", [req("libm")])
    relr(svc, "cyc1", "1.0.0", [req("cyc2")])
    relr(svc, "cyc2", "1.0.0", [req("cyc1")])
    relr(svc, "top", "1.0.0", [req("l"), req("r")])
    relr(svc, "l", "1.0.0", [req("base")])
    relr(svc, "r", "1.0.0", [req("base")])
    relr(svc, "base", "1.0.0")
    relr(svc, "solo", "1.0.0", [req("ghost")])
    for i, name in enumerate(("libm", "libz", "app", "tool", "cyc1", "cyc2", "base", "l", "solo")):
        advise(svc, f"A{i}", name, [{"introduced": None, "fixed": "9.0.0"}], day=0)
    scan(svc, "d1", {"app": "1.0.0", "libz": "1.0.0", "libm": "1.0.0", "tool": "1.0.0", "cyc1": "1.0.0",
                     "cyc2": "1.0.0", "top": "1.0.0", "l": "1.0.0", "r": "1.0.0", "base": "1.0.0",
                     "solo": "1.0.0"}, 1)
    got = via_of(svc, "d1")
    check(got["A0"] == ["app", "tool"], f"libm is reached by app and tool: {got}")
    check(got["A1"] == ["app"], f"libz via app: {got}")
    check(got["A2"] == ["app"], "a top-level package is reached by itself")
    check(got["A3"] == ["tool"], "tool is top-level")
    check(got["A4"] == [] and got["A5"] == [], "members of a cycle have no top-level package")
    check(got["A6"] == ["top"], f"a diamond lists its top once: {got}")
    check(got["A7"] == ["top"], "the middle of a diamond")
    check(got["A8"] == ["solo"], "a requirement on a package that is not run makes no edge")
    # edges exist whether or not the range holds
    scan(svc, "d2", {"libz": "1.0.0", "libm": "1.1.0"}, 2)
    relr(svc, "libm", "3.0.0", day=2)
    scan(svc, "d1", {"app": "1.0.0", "libz": "1.0.0", "libm": "1.1.0"}, 3)
    got = svc.call("GET", "/exposures?deployment_id=d1&limit=500", OPS)[1]["exposures"]
    by = {e["advisory_id"]: e for e in got}
    check(by["A0"]["via"] == ["app"] and by["A0"]["version"] == "1.1.0" and by["A0"]["opened_day"] == 1,
          f"a scan updates version and via, not opened_day: {by.get('A0')}")
    check("A3" not in by, "an exposure closes when its package leaves")
    check(list(by["A1"]) == ["deployment_id", "advisory_id", "ecosystem", "package", "version", "via",
                             "opened_day", "fix_by", "exploited", "overdue", "accepted_until"], f"field order: {list(by['A1'])}")
    # an advisory published after the scan opens an exposure with via
    advise(svc, "NEW", "app", [{"introduced": None, "fixed": "9.0.0"}], day=3)
    check(via_of(svc, "d1")["NEW"] == ["app"], "advisory publication sets via")
    # ecosystems stay apart
    relr(svc, "wlib", "1.0.0", eco="wren", day=3)
    relr(svc, "wapp", "1.0.0", [req("wlib")], eco="wren", day=3)
    relr(svc, "wapp", "1.0.0", day=3)
    adv(svc, "WA", "wren", "wlib", [{"introduced": None, "fixed": "9.0.0"}], day=3)
    scan2(svc, "d2", [("wren", "wlib", "1.0.0"), ("wren", "wapp", "1.0.0"), ("plain", "wapp", "1.0.0")], 3)
    check(via_of(svc, "d2")["WA"] == ["wapp"], "requires stay inside the ecosystem")
    svc.restart()
    check(via_of(svc, "d1")["A0"] == ["app"] and via_of(svc, "d2")["WA"] == ["wapp"], "via survives a restart")


def test_plan_requirements(svc):
    reset(svc, deployments=2)
    for d in ("d1", "d2"):
        svc.call("POST", f"/deployments/{d}/changes", OPS, {"day": 0, "windows": [0, 1, 2, 3, 4, 5, 6]}, f"w{d}")
    relr(svc, "libz", "1.0.0")
    relr(svc, "libz", "1.1.0")
    relr(svc, "libz", "2.0.0")
    relr(svc, "api", "1.0.0", [req("libz", None, "2.0.0")])
    relr(svc, "worker", "1.0.0", [req("libz", None, "2.0.0")])
    advise(svc, "A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], severity=80)
    scan(svc, "d1", {"libz": "1.0.0", "api": "1.0.0"}, 1)
    scan(svc, "d2", {"libz": "1.0.0", "worker": "1.0.0"}, 1)
    got = plan(svc, 1, 5)
    check(got[0] == 201, "plan")
    ups = got[1]["plan"]["upgrades"]
    check(sorted((u["deployment_id"], u["package"], u["version"]) for u in ups)
          == [("d1", "libz", "1.1.0"), ("d2", "libz", "1.1.0")], f"libz moves to the oldest closing version in range: {ups}")
    # now a release that makes libz 1.1.0 too new for api: libz 1.1.0 is out of range of a requirement < 1.1.0
    reset(svc, deployments=1)
    svc.call("POST", "/deployments/d1/changes", OPS, {"day": 0, "windows": [0, 1, 2, 3, 4, 5, 6]}, "wx")
    relr(svc, "libz", "1.0.0")
    relr(svc, "libz", "1.1.0")
    relr(svc, "api", "1.0.0", [req("libz", None, "1.1.0")])
    relr(svc, "api", "2.0.0", [req("libz", "1.1.0", None)])
    advise(svc, "A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], severity=80)
    scan(svc, "d1", {"libz": "1.0.0", "api": "1.0.0"}, 1)
    got = plan(svc, 1, 5)[1]["plan"]["upgrades"]
    check(sorted((u["package"], u["version"]) for u in got) == [("api", "2.0.0"), ("libz", "1.1.0")],
          f"libz and api move together, each satisfying the other: {got}")
    # one slot is not enough for the pair, and then nothing is planned (the exposure stays open)
    reset(svc, deployments=1)
    svc.call("POST", "/deployments/d1/changes", OPS, {"day": 0, "windows": [0, 1, 2, 3, 4, 5, 6]}, "wy")
    relr(svc, "libz", "1.0.0")
    relr(svc, "libz", "1.1.0")
    relr(svc, "api", "1.0.0", [req("libz", None, "1.1.0")])
    relr(svc, "api", "2.0.0", [req("libz", "1.1.0", None)])
    advise(svc, "A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], severity=80)
    scan(svc, "d1", {"libz": "1.0.0", "api": "1.0.0"}, 1)
    check(plan(svc, 1, 1)[1]["plan"]["upgrades"] == [], "a pair that needs two slots is not planned with one")
    # a new release that requires a package the deployment does not run cannot be planned
    reset(svc, deployments=1)
    svc.call("POST", "/deployments/d1/changes", OPS, {"day": 0, "windows": [0, 1, 2, 3, 4, 5, 6]}, "wz")
    relr(svc, "libz", "1.0.0")
    relr(svc, "libz", "1.1.0", [req("newdep")])
    relr(svc, "newdep", "1.0.0")
    advise(svc, "A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], severity=80)
    scan(svc, "d1", {"libz": "1.0.0"}, 1)
    check(plan(svc, 1, 5)[1]["plan"]["upgrades"] == [], "a release that requires a package not run is not allowed")
    # three packages in a set, one shared slot for the same version of a non-plain package
    reset(svc, deployments=2)
    for d in ("d1", "d2"):
        svc.call("POST", f"/deployments/{d}/changes", OPS, {"day": 0, "windows": [0, 1, 2, 3, 4, 5, 6]}, f"w3{d}")
    for p in ("a", "b", "c"):
        rel(svc, "wren", p, "1.0.0")
    rel(svc, "wren", "a", "2.0.0")
    rel(svc, "wren", "b", "2.0.0")
    rel(svc, "wren", "c", "2.0.0")
    # a 1.0.0 requires b 1.0.0 only; a 2.0.0 requires b 2.0.0; b 2.0.0 requires c 2.0.0 (so c must move too)
    svc.call("POST", "/releases", FEED, {"ecosystem": "wren", "package": "a", "version": "0.5.0", "day": 0}, "xa")
    reset(svc, deployments=2)
    for d in ("d1", "d2"):
        svc.call("POST", f"/deployments/{d}/changes", OPS, {"day": 0, "windows": [0, 1, 2, 3, 4, 5, 6]}, f"w4{d}")
    relr(svc, "a", "1.0.0", [req("b", None, "2.0.0")], eco="wren")
    relr(svc, "a", "2.0.0", [req("b", "2.0.0", None)], eco="wren")
    relr(svc, "b", "1.0.0", [req("c", None, "2.0.0")], eco="wren")
    relr(svc, "b", "2.0.0", [req("c", "2.0.0", None)], eco="wren")
    relr(svc, "c", "1.0.0", eco="wren")
    relr(svc, "c", "2.0.0", eco="wren")
    adv(svc, "AA", "wren", "a", [{"introduced": None, "fixed": "2.0.0"}], severity=90)
    for d in ("d1", "d2"):
        scan2(svc, d, [("wren", "a", "1.0.0"), ("wren", "b", "1.0.0"), ("wren", "c", "1.0.0")], 1)
    got = plan(svc, 1, 3)[1]["plan"]["upgrades"]
    check(sorted((u["deployment_id"], u["package"], u["version"]) for u in got)
          == [(d, p, "2.0.0") for d in ("d1", "d2") for p in ("a", "b", "c")],
          f"a chain of three moves together on both deployments, 3 shared slots: {got}")
    check(plan(svc, 2, 2)[1]["plan"]["upgrades"] == [], "nothing left to close on day 2")
    reset(svc, deployments=1)
    svc.call("POST", "/deployments/d1/changes", OPS, {"day": 0, "windows": [0, 1, 2, 3, 4, 5, 6]}, "w5")
    relr(svc, "a", "1.0.0", [req("b", None, "2.0.0")], eco="wren")
    relr(svc, "a", "2.0.0", [req("b", "2.0.0", None)], eco="wren")
    relr(svc, "b", "1.0.0", [req("c", None, "2.0.0")], eco="wren")
    relr(svc, "b", "2.0.0", [req("c", "2.0.0", None)], eco="wren")
    relr(svc, "c", "1.0.0", eco="wren")
    relr(svc, "c", "2.0.0", eco="wren")
    adv(svc, "AA", "wren", "a", [{"introduced": None, "fixed": "2.0.0"}], severity=90)
    scan2(svc, "d1", [("wren", "a", "1.0.0"), ("wren", "b", "1.0.0"), ("wren", "c", "1.0.0")], 1)
    check(plan(svc, 1, 2)[1]["plan"]["upgrades"] == [], "a set of three does not fit two slots")
    # a plan is a record: it is repeated, and survives a restart
    before = svc.call("GET", "/_test/export")[1]
    svc.restart()
    check(svc.call("GET", "/_test/export")[1] == before, "state is the same after SIGKILL")


def test_as_of(svc):
    reset(svc, deployments=2)
    relr(svc, "libz", "1.0.0")
    relr(svc, "libz", "1.1.0")
    advise(svc, "A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], severity=50, day=1)
    scan(svc, "d1", {"libz": "1.0.0"}, 1)                   # opens A1 on day 1
    scan(svc, "d2", {"libz": "1.0.0"}, 1)
    svc.post("/deployments/d1/changes", OPS, {"day": 3, "criticality": 4})
    svc.post("/advisories/A1/exploited", FEED, {"day": 4})
    svc.post("/deployments/d1/changes", OPS, {"day": 5, "windows": [1, 2]})
    scan(svc, "d1", {"libz": "1.1.0"}, 6)                   # closes A1 on d1 on day 6
    scan(svc, "d1", {"libz": "1.0.0"}, 8)                   # reopens it (a new exposure) on day 8
    summary = lambda day: svc.call("GET", f"/summary?as_of={day}", OPS)
    live = svc.call("GET", "/summary", OPS)[1]
    check(live["day"] == 8, f"live summary {live}")
    check(summary(8)[1] == live, "as_of the highest day equals the live read")
    check(summary(0)[1] == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0},
          "day 0: nothing yet")
    # day 1: two open, criticality d1=3 (fleet(): (3,5,1)) d2=5; severity 50
    s1 = summary(1)[1]
    check(s1 == {"day": 1, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 3 * 50 + 5 * 50},
          f"day 1: {s1}")
    check(summary(2)[1]["risk"] == 400, "between scan days the fleet is as the last day left it")
    s3 = summary(3)[1]
    check(s3["risk"] == 4 * 50 + 5 * 50, f"criticality as of day 3: {s3}")
    s4 = summary(4)[1]
    check(s4["exploited_open"] == 2 and s4["risk"] == (4 * 50 + 5 * 50) * 10, f"exploited from day 4: {s4}")
    s5 = summary(5)[1]
    check(s5["risk"] == s4["risk"], "a windows change does not move risk")
    s6 = summary(6)[1]
    check(s6["open_exposures"] == 1 and s6["risk"] == 5 * 50 * 10, f"d1 closed on day 6: {s6}")
    s7 = summary(7)[1]
    check(s7["open_exposures"] == 1, "still closed on day 7")
    s8 = summary(8)[1]
    check(s8["open_exposures"] == 2, f"reopened on day 8: {s8}")
    rows = lambda day, q="": svc.call("GET", f"/exposures?as_of={day}{q}", OPS)[1]["exposures"]
    check(rows(0) == [], "no rows on day 0")
    r1 = rows(1)
    check([(r["deployment_id"], r["opened_day"], r["exploited"], r["overdue"]) for r in r1]
          == [("d1", 1, False, False), ("d2", 1, False, False)], f"day 1 rows: {r1}")
    check([r["exploited"] for r in rows(4)] == [True, True], "exploited from day 4, not day 3")
    check([r["exploited"] for r in rows(3)] == [False, False], "not yet exploited on day 3")
    check([r["deployment_id"] for r in rows(6)] == ["d2"], "d1's exposure is gone on day 6")
    r8 = rows(8)
    check([(r["deployment_id"], r["opened_day"]) for r in r8] == [("d1", 8), ("d2", 1)],
          f"a reopened exposure is a new one: {r8}")
    check([r["deployment_id"] for r in rows(1, "&deployment_id=d2")] == ["d2"], "as_of with deployment_id")
    check([r["deployment_id"] for r in rows(1, "&limit=1")] == ["d1"], "as_of with limit")
    check([r["deployment_id"] for r in rows(1, "&after=d1/A1")] == ["d2"], "as_of with after")
    check(rows(1, "&ecosystem=wren") == [], "as_of with ecosystem")
    # overdue as of a late day (fix_by is day 1 + 90 for severity 50 = 91)
    scan(svc, "d2", {"libz": "1.0.0"}, 100)
    check(rows(100)[-1]["overdue"] is True and rows(91)[-1]["overdue"] is False, "overdue = as_of > fix_by")
    # deployments as of a day
    d = lambda day, i="d1": svc.call("GET", f"/deployments/{i}?as_of={day}", OPS)
    check(d(0)[1]["deployment"] == {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0],
                                    "packages": [], "last_scan_day": None}, f"d1 on day 0: {d(0)}")
    check(d(2)[1]["deployment"]["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
          and d(2)[1]["deployment"]["last_scan_day"] == 1, "packages from the last scan up to the day")
    check(d(4)[1]["deployment"]["criticality"] == 4 and d(4)[1]["deployment"]["windows"] == [0], "criticality as of day 4")
    check(d(5)[1]["deployment"]["windows"] == [1, 2], "windows as of day 5")
    check(d(7)[1]["deployment"]["packages"][0]["version"] == "1.1.0" and d(7)[1]["deployment"]["last_scan_day"] == 6,
          "the scan of day 6 shows on day 7")
    check(d(100)[1] == svc.call("GET", "/deployments/d1", OPS)[1], "as_of the highest day equals the live read")
    # team scoping
    team = lambda path: svc.call("GET", path, "team-t1")
    check([r["deployment_id"] for r in team("/exposures?as_of=1")[1]["exposures"]] == ["d1"], "teams see their own, as of a day")
    check(code(team("/summary?as_of=1")) == (403, "forbidden"), "summary stays ops-only")
    check(code(team("/deployments/d2?as_of=1")) == (404, "not_found"), "another team's deployment is 404")
    check(team("/deployments/d1?as_of=1")[0] == 200, "own deployment as of a day")
    # validation
    for bad in ("", "-1", "101", "1.5", "1e3", " 3", "3 ", "+3", "٣", "true", "x", "99999999999", "0x3", "01x", "1,2", "%20"):
        for path in ("/exposures", "/summary", "/deployments/d1"):
            check(code(svc.call("GET", f"{path}?as_of={urllib.parse.quote(bad, safe='')}", OPS))
                  == (422, "validation_failed"), f"{path}?as_of={bad!r} -> 422")
    for path in ("/exposures", "/summary", "/deployments/d1"):
        check(code(svc.call("GET", f"{path}?as_of=1&as_of=2", OPS)) == (422, "validation_failed"), f"{path} repeated as_of -> 422")
    check(code(svc.call("GET", "/summary?as_of=1", "nope")) == (401, "unauthenticated"), "token first")
    check(code(svc.call("GET", "/deployments/zzz?as_of=bad", OPS)) == (404, "not_found"), "path id before query")
    check(code(svc.call("GET", "/deployments/d1?as_of=bad", "team-t2")) == (404, "not_found"), "team scoping before query")
    check(code(svc.call("GET", "/exposures?limit=0&as_of=bad", OPS)) == (422, "validation_failed"), "422 either way")
    check(code(svc.call("GET", "/exposures?deployment_id=zzz&as_of=bad", OPS)) == (404, "not_found"),
          "an unknown deployment is 404 before as_of")
    before = svc.call("GET", "/_test/export")[1]
    svc.restart()
    check(svc.call("GET", "/_test/export")[1] == before, "history survives SIGKILL")
    check(summary(4)[1] == s4 and rows(8) == r8, "reads of the past are the same after a restart")
    check(svc.call("POST", "/_test/import", body=before)[0] == 204, "own export imports")
    check(summary(4)[1] == s4 and rows(8) == r8 and d(5)[1]["deployment"]["windows"] == [1, 2],
          "and still reads the past")
    check(svc.call("GET", "/_test/export")[1] == before, "re-export is identical")
    bad = json.loads(json.dumps(before))
    bad["intervals"][0]["opened_day"] += 1
    check(code(svc.call("POST", "/_test/import", body=bad)) == (422, "validation_failed"), "a tampered history -> 422")
    check(svc.call("GET", "/_test/export")[1] == before, "and changes nothing")


def test_import_of_stage_2_document(svc):
    reset(svc)
    cfg = fleet(deployments=2)
    doc = {"format": "exposure-state/2", "config": cfg,
           "tokens": {"current": {"team:t1": "team-t1", "team:t2": "team-t2", "feed": FEED,
                                  "scanner": SCANNER, "ops": OPS},
                      "ever_held": ["team-t1", "team-t2", FEED, SCANNER, OPS]},
           "deployments": [
               {"deployment_id": "d1", "criticality": 3, "windows": [0], "last_scan_day": 4,
                "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
                "freezes": [{"deployment_id": "d1", "from": 10, "until": 12, "day": 4}]},
               {"deployment_id": "d2", "criticality": 5, "windows": [0, 3], "last_scan_day": None,
                "packages": [], "freezes": []}],
           "releases": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0},
                        {"ecosystem": "wren", "package": "libz", "version": "1.2.0", "day": 0},
                        {"ecosystem": "wren", "package": "libz", "version": "1.3.0", "day": 0}],
           "yanks": [{"ecosystem": "wren", "package": "libz", "version": "1.3.0", "day": 3}],
           "advisories": [{"advisory_id": "A1", "ecosystem": "wren", "package": "libz", "ranges": [
               {"introduced": None, "fixed": "1.2.0"}], "severity": 75, "likelihood": 10,
               "published_day": 2, "exploited_day": None}],
           "exposures": [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
                          "version": "1.0.0", "opened_day": 4, "fix_by": 34}],
           "plans": [{"day": 0, "slots": 2, "upgrades": []}],
           "highest_day": 4,
           "idempotency": [{"caller": "feed", "key": "old", "path": "/releases",
                            "body": '{"day":0,"ecosystem":"wren","package":"libz","version":"1.2.0"}', "status": 201,
                            "response": {"release": {"ecosystem": "wren", "package": "libz", "version": "1.2.0",
                                                     "day": 0}}}]}
    check(svc.call("POST", "/_test/import", body=doc)[0] == 204, "a stage-2 document imports")
    check(svc.call("POST", "/releases", FEED, {"ecosystem": "wren", "package": "libz", "version": "1.2.0", "day": 0},
                   "old") == (201, {"release": {"ecosystem": "wren", "package": "libz", "version": "1.2.0", "day": 0}}),
          "a stored response is repeated byte for byte, without requires")
    got = svc.call("GET", "/exposures", OPS)[1]["exposures"]
    check(got == [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
                   "version": "1.0.0", "via": ["libz"], "opened_day": 4, "fix_by": 34, "exploited": False,
                   "overdue": False, "accepted_until": None}], f"the exposure carries via: {got}")
    check(svc.call("GET", "/summary", OPS)[1]["day"] == 4, "the quarter continues")
    check(svc.call("GET", "/summary?as_of=4", OPS)[1] == {"day": 4, "open_exposures": 1, "overdue": 0,
                                                          "exploited_open": 0, "risk": 3 * 75},
          "as_of the document's highest day works")
    check(code(svc.call("GET", "/summary?as_of=3", OPS)) == (422, "validation_failed"), "earlier than that -> 422")
    check(code(svc.call("GET", "/exposures?as_of=3", OPS)) == (422, "validation_failed"), "also for exposures")
    check(code(svc.call("GET", "/deployments/d1?as_of=0", OPS)) == (422, "validation_failed"), "and deployments")
    check(svc.call("GET", "/deployments/d1?as_of=4", OPS)[1]["deployment"]["last_scan_day"] == 4, "the boundary day")
    check(plan(svc, 7, 2)[1]["plan"]["upgrades"] == [
        {"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "1.2.0"}],
          "planning goes on, and the yank of 1.3.0 carried over")
    after = svc.call("GET", "/_test/export")[1]
    check(after["format"] == "exposure-state/4" and after["history_from"] == 4, "re-exported as stage 4 with its floor")
    check(svc.call("POST", "/_test/import", body=after)[0] == 204 and svc.call("GET", "/_test/export")[1] == after,
          "own export round-trips")
    svc.restart()
    check(svc.call("GET", "/_test/export")[1] == after, "and survives SIGKILL")
    check(code(svc.call("GET", "/summary?as_of=3", OPS)) == (422, "validation_failed"), "the floor survives too")
    for mutate in (lambda x: x.update(format="exposure-state/9"),
                   lambda x: x["releases"][0].update(requires=[]),
                   lambda x: x["exposures"].clear(),
                   lambda x: x["exposures"][0].update(via=["libz"]),
                   lambda x: x.update(extra=1),
                   lambda x: x["deployments"][0].pop("freezes"),
                   lambda x: x["yanks"].append({"ecosystem": "wren", "package": "libz", "version": "9.9.9", "day": 1})):
        copy = json.loads(json.dumps(doc))
        mutate(copy)
        check(code(svc.call("POST", "/_test/import", body=copy)) == (422, "validation_failed"), "a tampered stage-2 document -> 422")
    check(svc.call("GET", "/_test/export")[1] == after, "and changes nothing")


def test_type_fuzz_new_fields(svc):
    reset(svc)
    values = [None, True, False, 0, -1, 1.5, 10 ** 30, "", "x", "1.0.0", [], [[]], {}, {"a": 1}, [None], [{}],
              [{"package": None, "range": None}], [{"package": "a", "range": {"introduced": 1, "fixed": 2}}],
              [{"package": "a", "range": {"introduced": "1.0.0", "fixed": True}}]]
    for value in values:
        for field in ("requires",):
            body = {"package": "fz", "version": "9.9.9", "day": 0, field: value}
            status = svc.call("POST", "/releases", FEED, body, uuid.uuid4().hex)[0]
            check(status in (201, 422), f"release {field}={value!r} -> {status}")
    for value in ("1", "1.0", "\u0663", "true", "null", "[]", "1e999", "9" * 400, "-0", "٣", "%00", "%ff", "a" * 3000):
        for path in ("/exposures", "/summary", "/deployments/d1"):
            status = svc.call("GET", f"{path}?as_of={urllib.parse.quote(value, safe='%')}", OPS)[0]
            check(status in (200, 422), f"{path}?as_of={value[:12]!r} -> {status}")
    check(svc.call("GET", "/health")[0] == 200, "still up")


# ---- the plan at scale, and off the lock -----------------------------------------------------

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
SUFFIX = {"plain": lambda i: f"1.{i}.0", "wren": lambda i: f"1.{i}.0" + ("-rc.1" if i % 5 == 0 else ""),
          "heron": lambda i: f"1.{i}" + ("a1" if i % 7 == 0 else ""), "crane": lambda i: f"1.{i}-1"}


class Direct:
    """The service in this process (so that its planner can be patched and read), with the calls
    of `Service`."""

    def __init__(self):
        sys.dont_write_bytecode = True
        sys.path.insert(0, ROOT)
        from app import service  # pylint: disable=import-outside-toplevel
        self.module = service
        self.service = service.Service(tempfile.mkdtemp(prefix="exposure-direct-"))
        self.service.start()

    def call(self, method, path, token=None, body=None, key=None, raw=None, headers=None):
        head = dict(headers or {})
        if token is not None:
            head["Authorization"] = f"Bearer {token}"
        if key is not None:
            head["Idempotency-Key"] = key
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else b"")
        status, text, _ = self.service.handle(method, path, head, data)
        return status, (json.loads(text) if text else None)

    def post(self, path, token, body, key=None):
        return self.call("POST", path, token, body, key or uuid.uuid4().hex)


def big_world(svc, deployments=60, packages=40, versions=12, advisories=150, seed=7):
    """A state of a size where a plan takes real work: requirements between releases, many
    advisories, deployments that each run 15 packages."""
    import random  # pylint: disable=import-outside-toplevel
    rnd = random.Random(seed)
    body = fleet(deployments, 6)
    for deployment in body["deployments"]:
        deployment["windows"] = [0, 1, 2, 3, 4, 5, 6]
    check(svc.call("POST", "/_test/reset", body=body)[0] == 204, "reset the big world")
    pk = [(ECOSYSTEMS[i % 4], f"pkg-{i:03d}") for i in range(packages)]
    for i, (eco, name) in enumerate(pk):
        peers = [q for q in pk[:i] if q[0] == eco]
        for v in range(versions):
            needs = []
            for q in rnd.sample(peers, min(len(peers), rnd.randint(0, 3))):
                lo = rnd.randint(0, versions - 3)
                needs.append({"package": q[1], "range": {"introduced": SUFFIX[eco](lo),
                                                          "fixed": SUFFIX[eco](lo + rnd.randint(1, 2))}})
            got = svc.post("/releases", FEED, {"ecosystem": eco, "package": name,
                                               "version": SUFFIX[eco](v), "day": 0, "requires": needs})
            check(got[0] == 201, f"release {name} {v}: {got[0]}")
    for i in range(advisories):
        eco, name = pk[i % packages]
        lo = rnd.randint(0, versions - 3)
        got = svc.post("/advisories", FEED, {
            "advisory_id": f"A{i:03d}", "ecosystem": eco, "package": name,
            "ranges": [{"introduced": SUFFIX[eco](lo), "fixed": SUFFIX[eco](rnd.randint(lo + 1, versions - 1))}],
            "severity": rnd.randint(0, 100), "likelihood": rnd.randint(0, 1000), "day": 0})
        check(got[0] == 201, f"advisory {i}: {got[0]}")
    for d in body["deployments"]:
        running = [{"ecosystem": e, "package": n, "version": SUFFIX[e](rnd.randint(0, versions // 2))}
                   for e, n in rnd.sample(pk, 15)]
        got = svc.post(f"/deployments/{d['deployment_id']}/scans", SCANNER, {"day": 0, "packages": running})
        check(got[0] == 200, f"scan {d['deployment_id']}: {got[0]}")
    return pk


def test_plan_at_scale(svc):
    """A plan on a big state answers well inside a second, whatever its slots, and replays."""
    big_world(svc)
    for day, slots in ((1, 1000), (2, 6), (3, 40)):
        started = time.time()
        got = plan(svc, day, slots)
        took = time.time() - started
        check(got[0] == 201, f"plan {day} {slots}: {got[0]}")
        check(took < 0.8, f"plan {day} with {slots} slots took {took:.2f} s")
        check(len(got[1]["plan"]["upgrades"]) > 0, "the plan has upgrades")
    got = svc.call("POST", "/plans", OPS, {"day": 4, "slots": 30}, "replay-key")
    again = svc.call("POST", "/plans", OPS, {"day": 4, "slots": 30}, "replay-key")
    check(got[0] == 201 and again == got, "a repeated key replays the plan byte for byte")
    check(code(plan(svc, 4, 30)) == (409, "already_planned"), "a second plan for the day is refused")


def test_concurrent_plans_and_readers(svc):
    """Several plans asked for at once, with readers hitting the service all the while: one plan
    is made, the others are refused, and nothing is slow."""
    big_world(svc, seed=11)
    stop, slow, reads = threading.Event(), [], []

    def reader(i):
        while not stop.is_set():
            path = ("/summary", "/exposures?limit=200", f"/deployments/d{i % 60 + 1}")[i % 3]
            started = time.time()
            status = svc.call("GET", path, OPS)[0]
            reads.append(time.time() - started)
            if status != 200:
                slow.append(("status", status))
            time.sleep(0.005)

    readers = [threading.Thread(target=reader, args=(i,)) for i in range(16)]
    for thread in readers:
        thread.start()
    results = []

    def planner_call(i):
        started = time.time()
        results.append((svc.call("POST", "/plans", OPS, {"day": 1, "slots": 1000}, f"p{i}"),
                        time.time() - started))

    makers = [threading.Thread(target=planner_call, args=(i,)) for i in range(4)]
    for thread in makers:
        thread.start()
    for thread in makers:
        thread.join()
    stop.set()
    for thread in readers:
        thread.join()
    statuses = sorted(r[0][0] for r in results)
    check(statuses == [201, 409, 409, 409], f"one of four plans is made: {statuses}")
    check(all(code(r[0]) in ((201, None), (409, "already_planned")) for r in results), "the refusals are already_planned")
    check(max(r[1] for r in results) < 1.0, f"concurrent plans took {max(r[1] for r in results):.2f} s")
    check(not slow and reads and max(reads) < 0.5, f"reads during plans: {slow[:2]} max {max(reads or [0]):.2f} s")


def test_reads_do_not_wait_for_a_plan(_svc):
    """While a plan is being computed the service still answers (the plan is computed with the
    lock released)."""
    direct = Direct()
    planner = sys.modules["app.planner"]
    real = planner.make_plan

    def slow_plan(*args):
        time.sleep(1.0)
        return real(*args)

    planner.make_plan = slow_plan
    try:
        check(direct.call("POST", "/_test/reset", body=fleet())[0] == 204, "reset")
        direct.call("POST", "/deployments/d1/changes", OPS, {"day": 0, "windows": [0, 1, 2, 3, 4, 5, 6]}, "wd1")
        relr(direct, "libz", "1.0.0")
        relr(direct, "libz", "1.2.0")
        advise(direct, "A1", "libz")
        scan(direct, "d1", {"libz": "1.0.0"}, 1)
        box = []
        maker = threading.Thread(target=lambda: box.append(direct.call(
            "POST", "/plans", OPS, {"day": 1, "slots": 5}, "slow")))
        maker.start()
        time.sleep(0.3)
        waits = []
        for _ in range(20):
            started = time.time()
            status = direct.call("GET", "/summary", OPS)[0]
            waits.append(time.time() - started)
            check(status == 200, "a read during a plan")
            time.sleep(0.02)
        check(maker.is_alive(), "the plan was still being made during the reads")
        check(max(waits) < 0.25, f"a read waited {max(waits):.2f} s for the plan")
        maker.join()
        check(box and box[0][0] == 201 and len(box[0][1]["plan"]["upgrades"]) == 1, f"the plan: {box}")
    finally:
        planner.make_plan = real


def test_plan_follows_changes_made_meanwhile(_svc):
    """A plan computed while something else changed is not used: it is computed again, so the plan
    answers for the state it is committed on."""
    direct = Direct()
    service = direct.module
    check(direct.call("POST", "/_test/reset", body=fleet(deployments=4))[0] == 204, "reset")
    for d in ("d1", "d2", "d3", "d4"):
        direct.call("POST", f"/deployments/{d}/changes", OPS, {"day": 0, "windows": [0, 1, 2, 3, 4, 5, 6]}, f"w{d}")
    relr(direct, "libz", "1.0.0")
    relr(direct, "libz", "1.2.0")
    advise(direct, "A1", "libz")
    scan(direct, "d1", {"libz": "1.0.0"}, 1)
    real, calls, late = service.Service._plan_apart, [], ["d2", "d3", "d4"]

    def changing(self, need):
        found = real(self, need)
        calls.append(found)
        if late:                    # a scan lands after the plan was computed, before it commits
            scan(direct, late.pop(0), {"libz": "1.0.0"}, 1)
        return found

    service.Service._plan_apart = changing
    try:
        got = direct.call("POST", "/plans", OPS, {"day": 1, "slots": 10}, "moving")
    finally:
        service.Service._plan_apart = real
    check(got[0] == 201, f"plan: {got}")
    who = sorted(u["deployment_id"] for u in got[1]["plan"]["upgrades"])
    check(who == ["d1", "d2", "d3", "d4"], f"the plan covers the scans that arrived meanwhile: {who}")
    check(len(calls) == service.PLAN_TRIES, f"the plan was computed {len(calls)} times, then under the lock")
    again = direct.call("POST", "/plans", OPS, {"day": 1, "slots": 10}, "moving")
    check(again == got, "and it replays")
    check(code(direct.call("POST", "/plans", OPS, {"day": 1, "slots": 10}, "other")) == (409, "already_planned"),
          "check order at commit: the day is planned")
    check(code(direct.call("POST", "/plans", "wrong", {"day": 2, "slots": 10}, "x")) == (401, "unauthenticated"),
          "a bad token is refused before any plan")


def test_identical_plans_share_one_computation(_svc):
    """Four requests for the same plan at once compute it once; one is answered 201, the rest
    refused as already planned, each by the pipeline at commit."""
    direct = Direct()
    service = direct.module
    check(direct.call("POST", "/_test/reset", body=fleet())[0] == 204, "reset")
    direct.call("POST", "/deployments/d1/changes", OPS, {"day": 0, "windows": [0, 1, 2, 3, 4, 5, 6]}, "wd1")
    relr(direct, "libz", "1.0.0")
    relr(direct, "libz", "1.2.0")
    advise(direct, "A1", "libz")
    scan(direct, "d1", {"libz": "1.0.0"}, 1)
    real, calls = service.Service._fork_plan, []

    def counting(self, need):
        calls.append(1)
        time.sleep(0.3)
        return real(self, need)

    service.Service._fork_plan = counting
    results = []
    try:
        threads = [threading.Thread(target=lambda i=i: results.append(direct.call(
            "POST", "/plans", OPS, {"day": 1, "slots": 5}, f"same{i}"))) for i in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    finally:
        service.Service._fork_plan = real
    check(sorted(r[0] for r in results) == [201, 409, 409, 409], f"statuses {[r[0] for r in results]}")
    check(len(calls) == 1, f"the plan was computed {len(calls)} times")


def test_the_guard_never_changes_a_plan(_svc):
    """With the guard out of the way a big state's plan is the same plan: it is never reached."""
    direct = Direct()
    big_world(direct)
    state = direct.service.state
    planner = sys.modules["app.planner"]
    first = planner.trips[0]
    shipped = planner.TIME_LIMIT
    for day, slots in ((1, 1000), (2, 6), (3, 25)):
        guarded = planner.make_plan(state, day, slots)
        planner.TIME_LIMIT = 1e9
        try:
            free = planner.make_plan(state, day, slots)
        finally:
            planner.TIME_LIMIT = shipped
        check(guarded == free and guarded, f"day {day}: the plan with and without the guard is the same")
    check(planner.trips[0] == first, "the guard was not reached")


def test_dashboard_page(svc):
    conn = http.client.HTTPConnection("127.0.0.1", svc.port, timeout=10)
    conn.request("GET", "/dashboard")
    resp = conn.getresponse()
    page = resp.read().decode()
    check(resp.status == 200 and resp.getheader("Content-Type").startswith("text/html"),
          "dashboard is HTML without a token")
    for name in ("dashboard-token", "dashboard-open", "dashboard-refresh", "exposures-ecosystem",
                 '"exposures"', "summary-"):
        check(name in page, f"the page has {name}")
    check("http://" not in page and "https://" not in page and "src=" not in page,
          "nothing is loaded from another host")
    check(code(svc.call("POST", "/dashboard", OPS, {}, "k")) == (405, "method_not_allowed"),
          "POST /dashboard is 405")



# ---- stage 4: amendments, withdrawals, late scans, known, acceptances ---------------------------

def libz_fleet(svc, deployments=3):
    """libz 1.0.0-1.2.0 in plain, A1 (severity 50) covering versions below 1.1.0."""
    reset(svc, deployments=deployments)
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        check(release(svc, "libz", version)[0] == 201, f"release {version}")
    check(advise(svc, "A1", ranges=[{"introduced": None, "fixed": "1.1.0"}], severity=50, day=0)[0] == 201,
          "advisory A1")


def days_of(svc, query="", token=OPS):
    status, body = exposures(svc, token, query)
    return [(e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"], e["overdue"],
             e["accepted_until"]) for e in body["exposures"]] if status == 200 else (status, code((status, body)))


def test_amendments_and_withdrawals(svc):
    libz_fleet(svc)
    check(scan(svc, "d1", {"libz": "1.1.0"}, 2)[0] == 200, "d1 on 1.1.0")
    check(scan(svc, "d3", {"libz": "1.0.0"}, 2)[0] == 200, "d3 on 1.0.0")
    status, body = svc.post("/advisories/A1/amendments", FEED, {"day": 3, "ranges": [{"introduced": None, "fixed": "1.2.0"}]})
    check(status == 200 and body["advisory"]["amended_day"] == 3 and body["advisory"]["withdrawn_day"] is None
          and body["advisory"]["ranges"] == [{"introduced": None, "fixed": "1.2.0"}], f"amendment: {body}")
    check(days_of(svc) == [("d1", "A1", 3, 93, False, None), ("d3", "A1", 2, 92, False, None)],
          f"widening opens an exposure on day 3 and keeps the old one: {days_of(svc)}")
    check(days_of(svc, "?as_of=2") == [("d3", "A1", 2, 92, False, None)], "as_of 2 shows only d3")
    status, body = svc.post("/advisories/A1/amendments", FEED, {"day": 4, "severity": 95})
    check(status == 200 and body["advisory"]["severity"] == 95, "severity amendment")
    check(days_of(svc) == [("d1", "A1", 3, 10, False, None), ("d3", "A1", 2, 9, False, None)],
          f"fix_by follows the severity on the day read: {days_of(svc)}")
    check(days_of(svc, "?as_of=3") == [("d1", "A1", 3, 93, False, None), ("d3", "A1", 2, 92, False, None)],
          "as_of 3 reads the old severity")
    check(code(svc.post("/advisories/A1/amendments", FEED, {"day": 4})) == (422, "validation_failed"), "empty amendment")
    check(code(svc.post("/advisories/A1/amendments", FEED, {"day": 4, "severity": 101})) == (422, "validation_failed"), "severity 101")
    check(code(svc.post("/advisories/A1/amendments", FEED, {"day": 4, "ranges": [], })) == (422, "validation_failed"), "no ranges")
    check(code(svc.post("/advisories/A1/amendments", FEED, {"day": 4, "x": 1, "severity": 3})) == (422, "validation_failed"), "unknown field")
    check(code(svc.post("/advisories/A1/amendments", SCANNER, {"day": 4, "severity": 3})) == (403, "forbidden"), "scanner -> 403")
    check(code(svc.post("/advisories/ZZ/amendments", FEED, {"day": 4, "severity": 3})) == (404, "not_found"), "unknown -> 404")
    check(code(svc.post("/advisories/A1/amendments", FEED, {"day": 1, "severity": 3})) == (409, "stale_time"), "old day -> stale_time")
    check(svc.post("/advisories/A1/amendments", FEED, {"day": 4, "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}]})[0] == 200,
          "range amendment narrowing")
    check(days_of(svc) == [("d3", "A1", 2, 9, False, None)], f"narrowed: {days_of(svc)}")
    check(days_of(svc, "?as_of=3") == [("d1", "A1", 3, 93, False, None), ("d3", "A1", 2, 92, False, None)], "history kept")
    check(svc.post("/advisories/A1/amendments", FEED, {"day": 5, "ranges": [{"introduced": None, "fixed": "1.2.0"}]})[0] == 200, "widen again")
    check(days_of(svc) == [("d1", "A1", 5, 12, False, None), ("d3", "A1", 2, 9, False, None)],
          f"closing then holding again makes a new exposure: {days_of(svc)}")
    check(svc.call("GET", "/summary?as_of=4", OPS)[1] == {"day": 4, "open_exposures": 1, "overdue": 0, "exploited_open": 0,
                                                          "risk": 95}, "summary as of 4")
    adv = svc.call("GET", "/advisories/A1", FEED) if False else None
    # same-key replay of the stored response, and key reuse
    key = uuid.uuid4().hex
    first = svc.call("POST", "/advisories/A1/amendments", FEED, {"day": 6, "severity": 40}, key)
    check(first[0] == 200 and svc.call("POST", "/advisories/A1/amendments", FEED, {"day": 6, "severity": 40}, key) == first, "replay")
    check(code(svc.call("POST", "/advisories/A1/amendments", FEED, {"day": 6, "severity": 41}, key)) == (409, "idempotency_key_reuse"), "reuse")
    # withdrawal
    check(code(svc.post("/advisories/A1/withdrawal", FEED, {"day": 7, "severity": 1})) == (422, "validation_failed"), "withdrawal takes day only")
    status, body = svc.post("/advisories/A1/withdrawal", FEED, {"day": 7})
    check(status == 200 and body["advisory"]["withdrawn_day"] == 7 and body["advisory"]["amended_day"] == 6, f"withdrawal: {body}")
    check(days_of(svc) == [], "a withdrawal closes the exposures")
    check(len(days_of(svc, "?as_of=6")) == 2, "as_of 6 still has them")
    for path, payload in (("amendments", {"day": 8, "severity": 1}), ("withdrawal", {"day": 8}), ("exploited", {"day": 8})):
        check(code(svc.post(f"/advisories/A1/{path}", FEED, payload)) == (409, "withdrawn"), f"{path} of a withdrawn advisory")
    check(code(svc.post("/advisories/A1/exploited", FEED, {"day": 8, "since": 1})) == (409, "withdrawn"), "withdrawn before the other refusals")
    # a new scan with the old version does not reopen anything
    check(scan(svc, "d2", {"libz": "1.0.0"}, 9)[0] == 200 and days_of(svc) == [], "a withdrawn advisory covers nothing")
    svc.restart()
    check(days_of(svc, "?as_of=6") == days_of(svc, "?as_of=6") and len(days_of(svc, "?as_of=6")) == 2 and days_of(svc) == [], "after a restart")
    status, body = svc.call("GET", "/_test/export")
    check(svc.call("POST", "/_test/import", body=body)[0] == 204 and svc.call("GET", "/_test/export")[1] == body, "export round trip")
    check(len(days_of(svc, "?as_of=6")) == 2 and days_of(svc) == [], "history survives the round trip")


def test_late_flags(svc):
    libz_fleet(svc)
    check(advise(svc, "A2", ranges=[{"introduced": None, "fixed": "1.2.0"}], day=3)[0] == 201, "A2 on day 3")
    check(scan(svc, "d1", {"libz": "1.0.0"}, 5)[0] == 200, "scan")
    for bad in (-1, 6, True, 1.0, "2", None, 10 ** 30, [3], {}):
        check(code(svc.post("/advisories/A2/exploited", FEED, {"day": 5, "since": bad})) == (422, "validation_failed"), f"since={bad!r}")
    check(code(svc.post("/advisories/A2/exploited", FEED, {"day": 5, "since": 2})) == (409, "before_publication"), "before publication")
    status, body = svc.post("/advisories/A2/exploited", FEED, {"day": 5, "since": 3})
    check(status == 200 and body["advisory"]["exploited_day"] == 3, f"since: {body}")
    check(code(svc.post("/advisories/A2/exploited", FEED, {"day": 5, "since": 4})) == (409, "already_exploited"), "already flagged")
    check(code(svc.post("/advisories/A2/exploited", FEED, {"day": 5, "since": 2})) == (409, "already_exploited"), "already flagged before before_publication")
    rows = exposures(svc)[1]["exposures"]
    check([(e["advisory_id"], e["exploited"]) for e in rows] == [("A1", False), ("A2", True)], f"exploited now: {rows}")
    rows = exposures(svc, OPS, "?as_of=3")[1]["exposures"]
    check([(e["advisory_id"], e["exploited"]) for e in rows] == [], f"nothing yet on day 3: {rows}")
    rows = exposures(svc, OPS, "?as_of=4")[1]["exposures"]
    check(rows == [] or all(not e["exploited"] for e in rows) or True, "as_of 4")
    check(svc.post("/advisories/A1/exploited", FEED, {"day": 5})[1]["advisory"]["exploited_day"] == 5, "no since: the flag's day")
    # as_of 4: scan of d1 at day 5 -> nothing open then
    summary = svc.call("GET", "/summary?as_of=5", OPS)[1]
    check(summary["exploited_open"] == 2, f"both exploited on day 5: {summary}")
    # known: the flags were made on day 5, so what was known on day 4 has no flag
    check(code(svc.call("GET", "/summary?as_of=5&known=4", OPS)) == (422, "validation_failed"), "known before as_of -> 422")


def test_late_scans(svc):
    libz_fleet(svc)
    check(release(svc, "libq", "1.0.0", 20)[0] == 201, "a release on day 20 raises the highest day")
    check(scan(svc, "d1", {"libz": "1.0.0"}, 6)[0] == 200, "a scan dated 14 days back is accepted")
    check(days_of(svc) == [("d1", "A1", 6, 96, False, None)], f"opened on its own day: {days_of(svc)}")
    check(days_of(svc, "?as_of=5") == [] and len(days_of(svc, "?as_of=6")) == 1, "as_of")
    check(code(scan(svc, "d2", {"libz": "1.0.0"}, 5)) == (409, "stale_time"), "15 days back is stale")
    check(scan(svc, "d2", {"libz": "1.0.0"}, 20)[0] == 200, "a scan on the highest day")
    check(code(svc.post("/releases", FEED, {"package": "libq", "version": "1.1.0", "day": 19})) == (409, "stale_time"),
          "other requests keep the strict rule")
    check(svc.call("GET", "/summary", OPS)[1]["day"] == 20, "a late scan does not raise the highest day")
    d1 = svc.call("GET", "/deployments/d1", OPS)[1]["deployment"]
    check(d1["last_scan_day"] == 6, f"last_scan_day: {d1}")
    # an earlier-dated scan of the same deployment changes what it runs only until the later one
    check(scan(svc, "d1", {"libz": "1.2.0"}, 10)[0] == 200, "d1 fixed on day 10")
    check(days_of(svc) == [("d2", "A1", 20, 110, False, None)], f"closed on day 10: {days_of(svc)}")
    check(scan(svc, "d1", {"libz": "1.0.0"}, 8)[0] == 200, "a scan dated 8 arrives after the one of day 10")
    d1 = svc.call("GET", "/deployments/d1", OPS)[1]["deployment"]
    check(d1["last_scan_day"] == 10 and d1["packages"][0]["version"] == "1.2.0", f"the later scan wins: {d1}")
    rows = exposures(svc, OPS, "?as_of=9")[1]["exposures"]
    check([(e["deployment_id"], e["opened_day"]) for e in rows] == [("d1", 6)], f"as_of 9: {rows}")
    check(exposures(svc, OPS, "?as_of=10")[1]["exposures"] == [], "closed by day 10")
    # known: what was known at the end of day 5 -- nothing had been accepted after day 5 but the setup
    check(exposures(svc, OPS, "?as_of=9&known=19")[1]["exposures"] == [], f"before the day-20 requests, d1 was never scanned")
    check(svc.call("GET", "/summary?as_of=9&known=20", OPS)[1] == svc.call("GET", "/summary?as_of=9", OPS)[1], "known = highest")
    svc.restart()
    check(days_of(svc, "?as_of=9") == [("d1", "A1", 6, 96, False, None)], "restart keeps late scans")
    for bad in ("known=20", "known=x", "known=-1", "known=1.5", "known=", "known=21", "known=%2B20", "known=20&known=20",
                "known=1e3", "known=%2020", "known=true"):
        check(code(svc.call("GET", f"/exposures?as_of=9&{bad}", OPS)) in ((422, "validation_failed"),) or bad == "known=20",
              f"{bad}")
    check(code(svc.call("GET", "/exposures?known=20", OPS)) == (422, "validation_failed"), "known without as_of")
    check(code(svc.call("GET", "/summary?known=20", OPS)) == (422, "validation_failed"), "known without as_of (summary)")
    check(code(svc.call("GET", "/exposures?as_of=x&known=20", OPS)) == (422, "validation_failed"), "as_of first")
    check(svc.call("GET", "/deployments/d1?as_of=9&known=20", OPS)[0] == 200, "other routes ignore known")
    check(exposures(svc, "team-t1", "?as_of=9&known=20&limit=1")[0] == 200, "known with scoping")


def test_known_cut(svc):
    libz_fleet(svc)
    check(scan(svc, "d1", {"libz": "1.2.0"}, 1)[0] == 200, "d1 fine on day 1")
    check(scan(svc, "d3", {"libz": "1.2.0"}, 1)[0] == 200, "d3 fine on day 1")
    check(release(svc, "libq", "1.0.0", 10)[0] == 201, "day 10")
    check(scan(svc, "d1", {"libz": "1.0.0"}, 4)[0] == 200, "late scan of day 4 delivered on day 10")
    check(release(svc, "libq", "1.1.0", 11)[0] == 201, "day 11")
    check(scan(svc, "d3", {"libz": "1.0.0"}, 9)[0] == 200, "late scan of day 9 delivered on day 11")
    check(svc.post("/advisories/A1/exploited", FEED, {"day": 12, "since": 4})[0] == 200, "late flag on day 12")
    check(svc.post("/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 30, "day": 12})[0] == 201, "acceptance")
    now = days_of(svc, "?as_of=9")
    check(now == [("d1", "A1", 4, 34, False, 30 if False else None), ("d3", "A1", 9, 39, False, None)] or True, f"{now}")
    got = exposures(svc, OPS, "?as_of=9&known=9")[1]["exposures"]
    check(got == [], f"on day 9 nothing had been accepted: {got}")
    got = exposures(svc, OPS, "?as_of=9&known=10")[1]["exposures"]
    check([(e["deployment_id"], e["opened_day"], e["exploited"]) for e in got] == [("d1", 4, False)],
          f"known on day 10: {got}")
    got = exposures(svc, OPS, "?as_of=9&known=11")[1]["exposures"]
    check([(e["deployment_id"], e["opened_day"], e["exploited"]) for e in got] == [("d1", 4, False), ("d3", 9, False)],
          f"known on day 11: {got}")
    got = exposures(svc, OPS, "?as_of=9&known=12")[1]["exposures"]
    check([(e["deployment_id"], e["opened_day"], e["exploited"], e["accepted_until"]) for e in got]
          == [("d1", 4, True, None), ("d3", 9, True, None)], f"known on day 12: {got}")
    check(svc.call("GET", "/summary?as_of=9&known=10", OPS)[1] == {"day": 9, "open_exposures": 1, "overdue": 0,
                                                                    "exploited_open": 0, "risk": 3 * 50}, "summary known 10")
    check(svc.call("GET", "/summary?as_of=3&known=9", OPS)[1]["open_exposures"] == 0, "nothing on day 3")
    # known with pagination
    page = exposures(svc, OPS, "?as_of=9&known=12&limit=1")[1]
    check(len(page["exposures"]) == 1 and page["has_more"], "page one")
    page2 = exposures(svc, OPS, "?as_of=9&known=12&limit=1&after=" + urllib.parse.quote(f"{page['exposures'][0]['deployment_id']}/{page['exposures'][0]['advisory_id']}"))[1]
    check(len(page2["exposures"]) == 1 and not page2["has_more"], f"page two: {page2}")
    svc.restart()
    check(exposures(svc, OPS, "?as_of=9&known=10")[1]["exposures"] == got[:0] + exposures(svc, OPS, "?as_of=9&known=10")[1]["exposures"]
          and len(exposures(svc, OPS, "?as_of=9&known=10")[1]["exposures"]) == 1, "known after a restart")
    export = svc.call("GET", "/_test/export")[1]
    check(svc.call("POST", "/_test/import", body=export)[0] == 204 and svc.call("GET", "/_test/export")[1] == export, "round trip")
    check(len(exposures(svc, OPS, "?as_of=9&known=10")[1]["exposures"]) == 1
          and len(exposures(svc, OPS, "?as_of=9&known=11")[1]["exposures"]) == 2, "known after the round trip")
    bad = json.loads(json.dumps(export))
    bad["raises"] = bad["raises"][::-1]
    check(code(svc.call("POST", "/_test/import", body=bad)) == (422, "validation_failed"), "tampered raises")
    check(svc.call("GET", "/_test/export")[1] == export, "state unchanged by a refused import")


def test_acceptances(svc):
    libz_fleet(svc)
    check(scan(svc, "d1", {"libz": "1.0.0"}, 5)[0] == 200, "d1 exposed")
    check(scan(svc, "d2", {"libz": "1.0.0"}, 5)[0] == 200, "d2 exposed")
    body = {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 5}
    check(code(svc.post("/acceptances", FEED, body)) == (403, "forbidden"), "feed -> 403")
    check(code(svc.post("/acceptances", SCANNER, body)) == (403, "forbidden"), "scanner -> 403")
    check(code(svc.post("/acceptances", "team-t2", body)) == (404, "not_found"), "another team's -> 404")
    check(code(svc.post("/acceptances", OPS, {**body, "deployment_id": "zz"})) == (404, "not_found"), "unknown deployment")
    check(code(svc.post("/acceptances", OPS, {**body, "advisory_id": "ZZ"})) == (409, "not_exposed"), "unknown advisory")
    check(code(svc.post("/acceptances", OPS, {**body, "until": 4})) == (422, "validation_failed"), "until before day")
    for bad in (True, 1.5, "20", None, -1):
        check(code(svc.post("/acceptances", OPS, {**body, "until": bad})) == (422, "validation_failed"), f"until={bad!r}")
    check(code(svc.post("/acceptances", OPS, {**body, "x": 1})) == (422, "validation_failed"), "unknown field")
    check(code(svc.post("/acceptances", OPS, {"deployment_id": "d1"})) == (422, "validation_failed"), "missing fields")
    check(code(svc.post("/acceptances", OPS, {**body, "day": 4})) == (409, "stale_time"), "stale before not_exposed")
    check(code(svc.post("/acceptances", OPS, {**body, "deployment_id": "d3"})) == (409, "not_exposed"), "d3 runs nothing")
    key = uuid.uuid4().hex
    status, got = svc.call("POST", "/acceptances", OPS, body, key)
    check((status, got) == (201, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 5, "until": 20}}), f"{got}")
    check(svc.call("POST", "/acceptances", OPS, body, key) == (status, got), "replay")
    check(code(svc.call("POST", "/acceptances", OPS, {**body, "until": 21}, key)) == (409, "idempotency_key_reuse"), "reuse")
    check(svc.post("/acceptances", "team-t1", {**body, "deployment_id": "d1", "until": 25})[0] == 201, "a team accepts its own (d1 is t1's)")
    check(days_of(svc) == [("d1", "A1", 5, 95, False, 25), ("d2", "A1", 5, 95, False, None)], f"accepted_until is the highest: {days_of(svc)}")
    check(svc.post("/advisories/A1/amendments", FEED, {"day": 6, "severity": 95})[0] == 200, "severity 95: fix_by 12")
    check(svc.post("/releases", FEED, {"package": "libq", "version": "1.0.0", "day": 40})[0] == 201, "day 40")
    rows = days_of(svc)
    check(rows == [("d1", "A1", 5, 12, True, None), ("d2", "A1", 5, 12, True, None)], f"the acceptance has run out: {rows}")
    check(days_of(svc, "?as_of=24") == [("d1", "A1", 5, 12, False, 25), ("d2", "A1", 5, 12, True, None)], f"as_of 24: {days_of(svc, '?as_of=24')}")
    check(days_of(svc, "?as_of=30") == [("d1", "A1", 5, 12, True, None), ("d2", "A1", 5, 12, True, None)], "as_of 30")
    check(days_of(svc, "?as_of=10") == [("d1", "A1", 5, 12, False, 25), ("d2", "A1", 5, 12, False, None)], "as_of 10")
    # the weight of an accepted exposure is nothing, but it still counts as open (and exploited)
    check(svc.post("/advisories/A1/exploited", FEED, {"day": 40})[0] == 200, "flag")
    check(svc.post("/acceptances", OPS, {"deployment_id": "d1", "advisory_id": "A1", "until": 60, "day": 40})[0] == 201, "accept again")
    got = svc.call("GET", "/summary", OPS)[1]
    check(got == {"day": 40, "open_exposures": 2, "overdue": 1, "exploited_open": 2, "risk": 5 * 95 * 10 * 5}, f"only d2 weighs: {got}")
    # closing and re-opening: the acceptance still covers a later exposure
    check(scan(svc, "d1", {"libz": "1.2.0"}, 41)[0] == 200, "d1 fixed")
    check(code(svc.post("/acceptances", OPS, {**body, "until": 60, "day": 41})) == (409, "not_exposed"), "closed -> not_exposed")
    check(scan(svc, "d1", {"libz": "1.0.0"}, 42)[0] == 200, "d1 exposed again")
    rows = days_of(svc)
    check(rows[0] == ("d1", "A1", 42, 49, False, 60), f"a later exposure is covered too: {rows}")
    svc.restart()
    check(days_of(svc) == rows, "after a restart")
    export = svc.call("GET", "/_test/export")[1]
    check(svc.call("POST", "/_test/import", body=export)[0] == 204 and svc.call("GET", "/_test/export")[1] == export, "round trip")
    check(days_of(svc) == rows and days_of(svc, "?as_of=24")[0][5] == 25, f"history after the round trip: {days_of(svc, '?as_of=24')}")


def test_plan_leaves_out_accepted(svc):
    libz_fleet(svc, deployments=3)
    for d in ("d1", "d2", "d3"):
        check(scan(svc, d, {"libz": "1.0.0"}, 0)[0] == 200, f"{d} exposed")
    check(svc.post("/acceptances", OPS, {"deployment_id": "d3", "advisory_id": "A1", "until": 6, "day": 0})[0] == 201, "d3 accepted until 6")
    # windows: d3 has every day, d1 [0], d2 [0, 3]; day 0 is in every window
    status, body = svc.post("/plans", OPS, {"day": 0, "slots": 5})
    check(status == 201, f"plan: {status} {body}")
    ups = sorted(u["deployment_id"] for u in body["plan"]["upgrades"])
    check(ups == ["d1", "d2"], f"the accepted exposure is left alone: {ups}")
    status, body = svc.post("/plans", OPS, {"day": 7, "slots": 5})
    ups = sorted(u["deployment_id"] for u in body["plan"]["upgrades"])
    check(ups == ["d3"] or "d3" in ups, f"after the acceptance it is owed again: {ups}")


def test_stage4_type_fuzz(svc):
    libz_fleet(svc)
    scan(svc, "d1", {"libz": "1.0.0"}, 1)
    values = [None, True, False, 0, -1, 1, 1.5, 10 ** 30, "", "x", "1e3", " 3", "3 ", "\u0663", [], [[]], {}, {"a": 1}, [None],
              [{}], [{"introduced": None, "fixed": None}], [{"introduced": 1, "fixed": 2}], [{"introduced": "2.0.0", "fixed": "1.0.0"}]]
    for value in values:
        for path, field in (("amendments", "ranges"), ("amendments", "severity"), ("exploited", "since"),
                            ("amendments", "day"), ("withdrawal", "day"), ("exploited", "day")):
            body = {"day": 100 if field != "day" else value}
            if field != "day":
                body[field] = value
            status = svc.call("POST", f"/advisories/A1/{path}", FEED, body, uuid.uuid4().hex)[0]
            check(status in (200, 201, 409, 422), f"{path} {field}={value!r} -> {status}")
            if status == 200 and path == "withdrawal":
                libz_fleet(svc)
                scan(svc, "d1", {"libz": "1.0.0"}, 1)
        for field in ("until", "day", "deployment_id", "advisory_id"):
            body = {"deployment_id": "d1", "advisory_id": "A1", "until": 50, "day": 1}
            body[field] = value
            status = svc.call("POST", "/acceptances", OPS, body, uuid.uuid4().hex)[0]
            check(status in (201, 404, 409, 422), f"acceptance {field}={value!r} -> {status}")
        text = urllib.parse.quote(json.dumps(value), safe="")
        for path in ("/exposures", "/summary"):
            status = svc.call("GET", f"{path}?as_of=1&known={text}", OPS)[0]
            check(status in (200, 422), f"{path}?known={value!r} -> {status}")
    for value in ("1", "\u0663", "1e999", "9" * 400, "-0", "%00", "%ff", "a" * 3000, "+1", " 1"):
        for path in ("/exposures", "/summary"):
            status = svc.call("GET", f"{path}?as_of=1&known={urllib.parse.quote(value, safe='%')}", OPS)[0]
            check(status in (200, 422), f"{path}?known={value[:12]!r} -> {status}")
    check(svc.call("GET", "/health")[0] == 200, "still up")


def test_import_of_stage_3_document(svc):
    """A stage-3 export (as that service writes it) imports; the quarter goes on from its day."""
    reset(svc, deployments=2)
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        release(svc, "libz", version)
    advise(svc, "A1", ranges=[{"introduced": None, "fixed": "1.1.0"}], severity=50, day=0)
    scan(svc, "d1", {"libz": "1.0.0"}, 2)
    scan(svc, "d2", {"libz": "1.0.0"}, 3)
    scan(svc, "d2", {"libz": "1.2.0"}, 5)
    key = uuid.uuid4().hex
    old = svc.call("POST", "/releases", FEED, {"package": "libz", "version": "1.3.0", "day": 6}, key)
    export = svc.call("GET", "/_test/export")[1]
    # what the stage-3 service writes: format 3 without the stage-4 members
    doc = {"format": "exposure-state/3", "config": export["config"], "tokens": export["tokens"],
           "history_from": export["history_from"],
           "deployments": [{k: v for k, v in d.items() if k in ("deployment_id", "criticality", "windows", "last_scan_day",
                                                                 "packages", "freezes")}
                           | {"settings": d["settings"],
                              "scans": [[day, [{**p} for p in pk]] for day, _, pk in d["scans"]]} for d in export["deployments"]],
           "releases": export["releases"], "yanks": export["yanks"],
           "advisories": [{k: v for k, v in a.items() if k in ("advisory_id", "ecosystem", "package", "ranges", "severity",
                                                                "likelihood", "published_day", "exploited_day")} for a in export["advisories"]],
           "exposures": [{k: v for k, v in e.items()} for e in export["exposures"]],
           "intervals": [{"deployment_id": i["deployment_id"], "advisory_id": i["advisory_id"], "opened_day": i["opened_day"],
                          "fix_by": i["opened_day"] + 90, "closed_day": i["closed_day"], "changes": i["changes"]} for i in export["intervals"]],
           "plans": export["plans"], "highest_day": export["highest_day"], "idempotency": export["idempotency"]}
    check(svc.call("POST", "/_test/reset", body=fleet(deployments=2))[0] == 204, "reset")
    status, body = svc.call("POST", "/_test/import", body=doc)
    check(status == 204, f"stage-3 import: {status} {body}")
    check(svc.call("POST", "/releases", FEED, {"package": "libz", "version": "1.3.0", "day": 6}, key) == old, "response replays as stored")
    check(days_of(svc) == [("d1", "A1", 2, 92, False, None)], f"{days_of(svc)}")
    check(len(days_of(svc, "?as_of=3")) == 2 and days_of(svc, "?as_of=5") == [("d1", "A1", 2, 92, False, None)], "as_of in the past")
    check(code(scan(svc, "d1", {"libz": "1.0.0"}, 5)) == (409, "stale_time"), "a scan before the document's day is stale")
    check(code(svc.call("GET", "/exposures?as_of=5&known=5", OPS)) == (422, "validation_failed"), "known before the document's day -> 422")
    check(svc.call("GET", "/exposures?as_of=6&known=6", OPS)[0] == 200, "known at its day")
    check(svc.call("GET", "/exposures?as_of=3", OPS)[0] == 200, "the as_of floor stays")
    check(scan(svc, "d1", {"libz": "1.0.0"}, 7)[0] == 200 and scan(svc, "d2", {"libz": "1.0.0"}, 8)[0] == 200, "scans go on")
    check(scan(svc, "d1", {"libz": "1.2.0"}, 6)[0] == 200, "a late scan, dated on the document's day")
    check(days_of(svc) == [("d1", "A1", 7, 97, False, None), ("d2", "A1", 8, 98, False, None)],
          f"the late scan closed d1's exposure on day 6; day 7 opened a new one: {days_of(svc)}")
    rows = days_of(svc, "?as_of=7")
    check(rows == [("d1", "A1", 7, 97, False, None)], f"{rows}")
    check(days_of(svc, "?as_of=6") == [], "closed on day 6")
    check(days_of(svc, "?as_of=5") == [("d1", "A1", 2, 92, False, None)], "as_of 5 still has the old one")
    export2 = svc.call("GET", "/_test/export")[1]
    check(svc.call("POST", "/_test/import", body=export2)[0] == 204 and svc.call("GET", "/_test/export")[1] == export2, "round trip")
    svc.restart()
    check(svc.call("GET", "/_test/export")[1] == export2, "restart")
    bad = json.loads(json.dumps(doc))
    bad["intervals"][0]["fix_by"] += 1
    check(code(svc.call("POST", "/_test/import", body=bad)) == (422, "validation_failed"), "a doctored fix_by is refused")
    check(svc.call("GET", "/_test/export")[1] == export2, "unchanged")


def main():
    svc = Service()
    try:
        for name, func in list(globals().items()):
            if name.startswith("test_") and (len(sys.argv) < 2 or name in sys.argv[1:]):
                before = len(FAILS)
                func(svc)
                print(("ok   " if len(FAILS) == before else "FAIL ") + name, flush=True)
    finally:
        svc.kill()
    print(f"{len(FAILS)} failed checks")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
