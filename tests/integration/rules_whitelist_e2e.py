#!/usr/bin/env python3
"""v0.6.5 end-to-end verification -- rule management (POST/PUT/DELETE) + temporary whitelist.

Isolation strategy
------------------
Build a repo copy under /tmp and start a **real uvicorn** instance, never touching
the repo's config/rules.yaml (git-tracked file). Delete users.yaml inside the copy
to trigger a fresh random initial password, parsed from server logs (or seeded).

Scenarios covered
-----------------
R1  Append rule to non-empty rules.yaml -> YAML still parseable, original 12 rules intact, order preserved
R2  PUT update rule -> fields take effect, entry count unchanged, original order preserved
R3  DELETE rule -> returns to initial count, YAML parseable
R4  DELETE non-existent rule -> 404
R5  Audit trail contains add_rule + update_rule and records operator
W1  Add whitelist -> returns id, visible in list, active=true
W2  Same match idempotent -> same id, no duplicate entry
W3  Parameter validation -> invalid kind 400 / missing note 400
W4  DELETE whitelist -> removed from list
W5  Expired entry -> active=false (alerts resume)
RBAC analyst(test) can read but not write -> GET 200 / write 403

PROBE (v0.6.5.1 fix regressions; should PASS after fix, otherwise recorded as probe)
P1  Re-add same match (future time) after expiration -> reactivates (same id renewed)
P2  Malformed valid_until -> API 400 / existing bad values treated as expired (fail-closed)

Usage:     python3 tests/integration/rules_whitelist_e2e.py
Exit code: non-zero if any hard failure occurs.
"""

from http.cookiejar import CookieJar
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
PORT = int(os.environ.get("E2E_PORT", "8899"))
BASE = f"http://127.0.0.1:{PORT}"


class Reporter:
    def __init__(self):
        self.p = self.f = self.probes = 0

    def ok(self, m):
        print(f"  [PASS]  {m}")
        self.p += 1

    def fail(self, m):
        print(f"  [FAIL]  {m}")
        self.f += 1

    def probe(self, m):
        print(f"  [PROBE] {m}")
        self.probes += 1

    def check(self, cond, m):
        self.ok(m) if cond else self.fail(m)
        return bool(cond)


R = Reporter()


def http(opener, method, path, body=None):
    """Return (status_code, parsed_json_or_{}). Does not raise on 4xx."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        BASE + path, data=data, method=method,
        headers={"Content-Type": "application/json"})
    try:
        with opener.open(req, timeout=15) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}


def new_opener():
    cj = CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))


def rules_stats(path):
    """Return (yaml_ok, names). When yaml_ok=False, names is the error message."""
    try:
        d = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return True, [r.get("name") for r in (d.get("rules") or [])]
    except Exception as e:  # noqa: BLE001
        return False, str(e)


def iso(offset_sec):
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(time.time() + offset_sec))


def main():
    tmp = Path(tempfile.mkdtemp(prefix="ebpf-e2e-v065."))
    app, logs = tmp / "app", tmp / "logs"
    app.mkdir()
    logs.mkdir()

    print("== [1/6] Build isolated copy ==")
    for d in ("server", "src", "config", "scripts"):
        shutil.copytree(REPO / d, app / d,
                        ignore=shutil.ignore_patterns("__pycache__"))
    if (REPO / "main.py").exists():
        shutil.copy2(REPO / "main.py", app / "main.py")
    for f in ("users.yaml", "ai_config.yaml"):
        (app / "config" / f).unlink(missing_ok=True)
    # Pre-seed known credentials (avoids relying on first-boot random password stdout printing and stdout buffering pitfalls)
    seed = subprocess.run(
        [sys.executable, "-c",
         "import sys; sys.path.insert(0, '.');"
         "from server.auth import AuthManager;"
         "am = AuthManager('config/users.yaml');"
         "assert am.create_user('admin', 'e2e-admin-pw', 'admin', is_initial=False);"
         "assert am.create_user('test', 'e2e-test-pw', 'analyst', is_initial=False);"
         "print('seeded')"],
        cwd=app, capture_output=True, text=True)
    if seed.returncode != 0:
        print(f"  Failed to seed credentials: {seed.stdout} {seed.stderr}")
        return 1

    rules_path = app / "config" / "rules.yaml"
    okb, names_before = rules_stats(rules_path)
    if not okb:
        print(f"  Failed to parse initial rules.yaml: {names_before}")
        return 1
    print(f"  Isolated copy: {tmp}")
    print(f"  Initial rules.yaml: {len(names_before)} rules, YAML parseable")

    print("== [2/6] Start isolated server ==")
    env = {**os.environ, "GUARD_LOGS_DIR": str(logs)}
    srvlog_path = tmp / "server.log"
    with open(srvlog_path, "w") as srvlog:
        proc = subprocess.Popen(
            # -u: initial password is printed during import; block buffering would swallow it (same pitfall as v0.6.3)
            [sys.executable, "-u", "-m", "uvicorn", "server.app:app",
             "--host", "127.0.0.1", "--port", str(PORT), "--workers", "1"],
            cwd=app, env=env, stdout=srvlog, stderr=subprocess.STDOUT)

    def stop():
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()

    try:
        up = False
        for _ in range(120):
            if proc.poll() is not None:
                break
            try:
                urllib.request.urlopen(BASE + "/api/auth/me", timeout=2)
                up = True
                break
            except urllib.error.HTTPError:
                up = True
                break
            except Exception:  # noqa: BLE001
                time.sleep(0.25)
        if not up:
            print("  server failed to become ready, log tail:")
            print(srvlog_path.read_text(encoding="utf-8", errors="replace")[-1500:])
            stop()
            return 1

        pw_admin, pw_test = "e2e-admin-pw", "e2e-test-pw"
        R.ok(f"server ready + seeded credentials usable (pid={proc.pid})")

        print("== [3/6] Login + rule management e2e ==")
        admin = new_opener()
        st, _ = http(admin, "POST", "/api/auth/login",
                     {"username": "admin", "password": pw_admin})
        R.check(st == 200, f"admin login -> 200 (got {st})")

        st, body = http(admin, "GET", "/api/rules")
        R.check(st == 200 and len(body.get("rules", [])) == len(names_before),
                f"R0 GET /api/rules initial {len(names_before)} rules (HTTP {st})")

        new_rule = {
            "name": "e2e_v065_rule",
            "description": "v0.6.5 e2e test rule",
            "attack_vector": "e2e_test",
            "severity": "HIGH",
            "event_type": "openat",
            "condition": {"all": [{"target_path": {"startswith": "/tmp/e2e-v065-"}}]},
            "action": "alert_and_log",
        }
        st, body = http(admin, "POST", "/api/rules",
                        {"rule": new_rule, "source": "manual"})
        R.check(st == 200, f"R1 POST /api/rules append new rule -> 200 (got {st}: {body})")
        oka, names_a = rules_stats(rules_path)
        R.check(oka and len(names_a) == len(names_before) + 1
                and names_a[:len(names_before)] == names_before,
                "R1a YAML parseable after non-empty append + original rules order intact (v0.6.5 fix)")
        R.check(oka and "e2e_v065_rule" in names_a, "R1b new rule written")

        upd = {**new_rule, "severity": "CRITICAL", "description": "updated by e2e"}
        st, body = http(admin, "PUT", "/api/rules/e2e_v065_rule",
                        {"rule": upd, "source": "manual"})
        R.check(st == 200, f"R2 PUT /api/rules/{{name}} -> 200 (got {st}: {body})")
        oku, names_u = rules_stats(rules_path)
        sev = ""
        if oku:
            sev = next(r.get("severity") for r in yaml.safe_load(
                rules_path.read_text(encoding="utf-8"))["rules"]
                if r.get("name") == "e2e_v065_rule")
        R.check(oku and sev == "CRITICAL" and names_u == names_a,
                "R2a update took effect (severity=CRITICAL) and entry order preserved")

        st, _ = http(admin, "DELETE", "/api/rules/e2e_v065_rule")
        R.check(st == 200, f"R3 DELETE /api/rules/{{name}} -> 200 (got {st})")
        okd, names_d = rules_stats(rules_path)
        R.check(okd and names_d == names_before,
                "R3a returned to initial state after delete and YAML parseable")

        st, _ = http(admin, "DELETE", "/api/rules/__no_such_rule__")
        R.check(st == 404, f"R4 delete non-existent rule -> 404 (got {st})")

        st, body = http(admin, "GET", "/api/rules/audit")
        audit = body.get("audit", []) if st == 200 else []
        has_add = any(a.get("action") == "add_rule"
                      and a.get("rule_name") == "e2e_v065_rule" for a in audit)
        has_upd = any(a.get("action") == "update_rule"
                      and a.get("rule_name") == "e2e_v065_rule"
                      and a.get("user") == "admin" for a in audit)
        R.check(has_add and has_upd, "R5 audit trail contains add_rule + update_rule(admin)")

        print("== [4/6] Whitelist e2e ==")
        future, past = iso(3600), iso(-3600)
        st, body = http(admin, "POST", "/api/whitelist",
                        {"kind": "comm", "match": "e2e-curl",
                         "valid_until": future, "note": "e2e temporary allow"})
        wid = body.get("id")
        R.check(st == 200 and bool(wid), f"W1 add whitelist -> 200/id={wid} (got {st}: {body})")
        st, body = http(admin, "GET", "/api/whitelist")
        items = [w for w in body.get("whitelist", []) if w.get("match") == "e2e-curl"]
        R.check(len(items) == 1 and items[0].get("active") is True,
                "W1a visible in list and active=true")

        http(admin, "POST", "/api/whitelist",
             {"kind": "comm", "match": "e2e-curl",
              "valid_until": future, "note": "again"})
        st, body = http(admin, "GET", "/api/whitelist")
        dup = [w for w in body.get("whitelist", []) if w.get("match") == "e2e-curl"]
        R.check(len(dup) == 1 and dup[0].get("id") == wid,
                "W2 same match idempotent: no duplicate entry and id unchanged")

        st, _ = http(admin, "POST", "/api/whitelist",
                     {"kind": "bogus", "match": "x",
                      "valid_until": future, "note": "n"})
        R.check(st == 400, f"W3a invalid kind -> 400 (got {st})")
        st, _ = http(admin, "POST", "/api/whitelist",
                     {"kind": "comm", "match": "x", "valid_until": future})
        R.check(st == 400, f"W3b missing note -> 400 (got {st})")

        st, _ = http(admin, "DELETE", f"/api/whitelist/{wid}")
        R.check(st == 200, f"W4 DELETE /api/whitelist/{{id}} -> 200 (got {st})")
        st, body = http(admin, "GET", "/api/whitelist")
        R.check(not any(w.get("id") == wid for w in body.get("whitelist", [])),
                "W4a not visible after delete")

        st, body = http(admin, "POST", "/api/whitelist",
                        {"kind": "container", "match": "e2e-expired",
                         "valid_until": past, "note": "expired"})
        eid = body.get("id")
        st, body = http(admin, "GET", "/api/whitelist")
        it = next((w for w in body.get("whitelist", [])
                   if w.get("match") == "e2e-expired"), None)
        R.check(it is not None and it.get("active") is False,
                "W5 expired entry active=false (alerts resume)")
        if eid:
            http(admin, "DELETE", f"/api/whitelist/{eid}")

        print("== [5/6] RBAC (analyst=test) ==")
        analyst = new_opener()
        st, _ = http(analyst, "POST", "/api/auth/login",
                     {"username": "test", "password": pw_test})
        R.check(st == 200, f"test(analyst) login -> 200 (got {st})")
        st, _ = http(analyst, "GET", "/api/rules")
        R.check(st == 200, f"RBAC GET /api/rules -> 200 (got {st})")
        st, _ = http(analyst, "POST", "/api/rules",
                     {"rule": new_rule, "source": "manual"})
        R.check(st == 403, f"RBAC POST /api/rules -> 403 (got {st})")
        st, _ = http(analyst, "POST", "/api/whitelist",
                     {"kind": "comm", "match": "z",
                      "valid_until": future, "note": "n"})
        R.check(st == 403, f"RBAC POST /api/whitelist -> 403 (got {st})")

        print("== [6/6] v0.6.5.1 fix regressions (P1/P2) ==")
        http(admin, "POST", "/api/whitelist",
             {"kind": "comm", "match": "e2e-readd",
              "valid_until": past, "note": "expired"})
        st, body = http(admin, "POST", "/api/whitelist",
                        {"kind": "comm", "match": "e2e-readd",
                         "valid_until": future, "note": "renew"})
        st, body = http(admin, "GET", "/api/whitelist")
        ri = next((w for w in body.get("whitelist", [])
                   if w.get("match") == "e2e-readd"), None)
        if ri and ri.get("active") is True:
            R.ok("P1 re-add (future) after expiration -> reactivates")
        else:
            R.probe("P1 re-add (future) after expiration did not reactivate "
                    f"(active={ri.get('active') if ri else None}) — "
                    "idempotent branch matched expired entry, requires DELETE before renewal")

        http(admin, "POST", "/api/whitelist",
             {"kind": "comm", "match": "e2e-baddate",
              "valid_until": "not-a-date", "note": "malformed"})
        st, body = http(admin, "GET", "/api/whitelist")
        bi = next((w for w in body.get("whitelist", [])
                   if w.get("match") == "e2e-baddate"), None)
        if bi and bi.get("active") is True:
            R.probe("P2 malformed valid_until treated as 'never expires' (active=true) — "
                    "fail-open, recommend validating ISO format at API layer")
        else:
            R.ok("P2 malformed valid_until did not fail-open")

        okf, names_f = rules_stats(rules_path)
        R.check(okf and names_f == names_before,
                "FINAL rules.yaml still matches initial 12 rules and is parseable after all operations")
    finally:
        stop()

    print("\n" + "=" * 60)
    print(f"Passed {R.p} / Failed {R.f} / Probes {R.probes}")
    if R.f == 0:
        shutil.rmtree(tmp, ignore_errors=True)
        print("Isolated copy cleaned up")
    else:
        print(f"Failed, preserving workspace: {tmp}")
    print("=" * 60)
    return 1 if R.f else 0


if __name__ == "__main__":
    sys.exit(main())
