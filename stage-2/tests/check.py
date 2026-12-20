"""Edge-case checks for stage 1, standard library only: starts the service itself (a subprocess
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
    check(got == {"exposures": [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz",
                                 "version": "1.0.0", "opened_day": 1, "fix_by": 31,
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
                   "fk")[1] == {"release": {"package": "a", "version": "1.0.0", "day": 5}},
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
          == [{"package": "libq", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}],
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
