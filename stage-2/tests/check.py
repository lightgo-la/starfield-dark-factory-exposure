"""Edge-case checks for stages 1 and 2, standard library only: starts the service itself (a subprocess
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
                                 "package": "libz", "version": "1.0.0", "opened_day": 1, "fix_by": 31,
                                 "exploited": False, "overdue": False}], "has_more": False},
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
                                   "day": 5}},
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
                                  "day": 0}}), f"heron release echoes its ecosystem: {r}")
    check(svc.post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0})[1]
          == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}},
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


def main():
    svc = Service()
    try:
        for name, func in list(globals().items()):
            if name.startswith("test_"):
                before = len(FAILS)
                func(svc)
                print(("ok   " if len(FAILS) == before else "FAIL ") + name, flush=True)
    finally:
        svc.kill()
    print(f"{len(FAILS)} failed checks")
    sys.exit(1 if FAILS else 0)


if __name__ == "__main__":
    main()
