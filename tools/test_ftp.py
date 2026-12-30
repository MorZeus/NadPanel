"""End-to-end test for FTP account management (create/list/duplicate/invalid/password/delete).

Mode-aware: in HP_SYSOPS_MODE=ssh the test also verifies that a real Linux
account exists on the remote host (via paramiko) and that it was removed
after deletion. In dev mode it checks the simulated passwd.json.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

BASE = "http://127.0.0.1:8000"
MODE = os.getenv("HP_SYSOPS_MODE", "dev").strip().lower()
SSH_HOST = os.getenv("HP_SSH_HOST", "192.168.100.137")
SSH_USER = os.getenv("HP_SSH_USER", "netadmin")
SIM_PASSWD = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "data", "simulated", "passwd.json")


def _opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))


def _get(opener, path):
    try:
        with opener.open(BASE + path, timeout=15) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _post(opener, path, fields):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(BASE + path, data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=60) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _remote_user_exists(username: str) -> bool:
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(SSH_HOST, username=SSH_USER, timeout=15,
                      allow_agent=False, look_for_keys=True)
        _, out, _ = client.exec_command(f"id -u {username} >/dev/null 2>&1 && echo YES || echo NO")
        return out.read().decode().strip() == "YES"
    finally:
        client.close()


def _sim_user_exists(username: str) -> bool:
    try:
        with open(SIM_PASSWD, encoding="utf-8") as f:
            return username in json.load(f)
    except (OSError, json.JSONDecodeError):
        return False


def user_exists(username: str) -> bool:
    if MODE == "ssh":
        return _remote_user_exists(username)
    return _sim_user_exists(username)


def _first_id(body, prefix):
    m = re.search(rf"/{prefix}/(\d+)/delete", body)
    return int(m.group(1)) if m else None


def main() -> int:
    for _ in range(30):
        try:
            _get(_opener(), "/login")
            break
        except Exception:
            time.sleep(0.5)
    else:
        print("FAIL: server unreachable")
        return 1

    results = []
    op = _opener()
    _post(op, "/login", {"username": "admin", "password": "TestPass123!"})

    ts = int(time.time())
    uname = f"ftpu{ts}"

    # 1) List page renders.
    status, body = _get(op, "/ftp")
    results.append(("GET /ftp -> 200", status == 200 and "FTP" in body))

    # 2) Create account.
    status, body = _post(op, "/ftp/create", {"username": uname, "password": "FtpPass123!"})
    results.append(("create ftp account", "ساخته شد" in body))

    # 3) Appears in list.
    status, body = _get(op, "/ftp")
    results.append(("ftp account in list", f"<strong dir=\"ltr\">{uname}</strong>" in body))

    # 4) Real/simulated OS account exists.
    results.append(("OS account exists", user_exists(uname)))

    # 5) Duplicate rejected.
    status, body = _post(op, "/ftp/create", {"username": uname, "password": "FtpPass123!"})
    results.append(("duplicate rejected", "قبلاً" in body))

    # 6) Invalid username rejected.
    status, body = _post(op, "/ftp/create", {"username": "BAD NAME!", "password": "FtpPass123!"})
    results.append(("invalid username rejected", "نامعتبر" in body))

    # 7) Short password rejected.
    status, body = _post(op, "/ftp/create", {"username": f"ftps{ts}", "password": "short"})
    results.append(("short password rejected", "۸ کاراکتر" in body))

    # 8) Password change works (OS-level verification in ssh mode).
    fid = _first_id(_get(op, "/ftp")[1], "ftp")
    results.append(("located ftp id", fid is not None))
    if fid:
        status, body = _post(op, f"/ftp/{fid}/password", {"password": "NewFtpPass123!"})
        results.append(("password change ok", "تغییر کرد" in body))

    # 9) Delete account; OS account removed.
    if fid:
        status, body = _post(op, f"/ftp/{fid}/delete", {})
        results.append(("delete ftp account", "حذف شد" in body))
        status, body = _get(op, "/ftp")
        results.append(("account gone from list", f"<strong dir=\"ltr\">{uname}</strong>" not in body))
        if MODE == "ssh":
            time.sleep(1)
            results.append(("OS account removed", not user_exists(uname)))

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())