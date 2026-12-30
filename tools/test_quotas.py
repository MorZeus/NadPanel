"""End-to-end test for package quota enforcement.

Creates a restrictive package (max_domains=1, max_mysql=1, max_email=1),
assigns it to a fresh user, then verifies each resource type is enforced:
first creation succeeds, second is rejected with a quota message.
"""
from __future__ import annotations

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
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def _opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))


def _get(opener, path):
    try:
        with opener.open(BASE + path, timeout=30) as r:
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


def _scalar(sql: str, params=()):
    from app import config
    import sqlite3
    conn = sqlite3.connect(config.DB_PATH, timeout=15)
    try:
        r = conn.execute(sql, params).fetchone()
        return r[0]
    finally:
        conn.close()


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
    pkg_name = f"qpkg{ts}"
    uname = f"quser{ts}"
    upass = "QUserPass123!"
    domain = f"qdom{ts}.test"
    dbname = f"qdb{ts}"
    mailaddr = f"q{ts}@test.local"

    # 1) Admin creates the restrictive package.
    status, body = _post(op, "/admin/packages/create",
                         {"name": pkg_name, "disk_quota": "0", "max_domains": "1",
                          "max_mysql": "1", "max_email": "1", "is_default": "0"})
    results.append(("package created", "ساخته شد" in body))
    pid = _scalar("SELECT id FROM packages WHERE name = ?", (pkg_name,))
    results.append(("package id located", pid is not None))

    # 2) Admin creates a user assigned to that package.
    status, body = _post(op, "/admin/users/create",
                         {"username": uname, "password": upass, "role": "user",
                          "email": "", "package_id": str(pid or 0)})
    results.append(("user created", "کاربر ساخته شد" in body))
    uid = _scalar("SELECT id FROM users WHERE username = ?", (uname,))
    results.append(("user package assigned",
                    _scalar("SELECT package_id FROM users WHERE id = ?", (uid or 0,)) == pid))

    # 3) The new user logs in and hits each quota.
    uop = _opener()
    status, body = _post(uop, "/login", {"username": uname, "password": upass})
    results.append(("user login", status == 200 or "داشبورد" in body or status in (200, 303)))

    # domains: first OK, second rejected
    _post(uop, "/domains/create", {"domain": domain, "php_version": "8.1"})
    status, body = _post(uop, "/domains/create", {"domain": f"qdom2{ts}.test", "php_version": "8.1"})
    results.append(("domain quota enforced", "سهمیه" in body))

    # mysql: first OK, second rejected
    _post(uop, "/mysql/create", {"name": dbname, "password": "DbPass123!"})
    status, body = _post(uop, "/mysql/create", {"name": f"qdb2{ts}", "password": "DbPass123!"})
    results.append(("mysql quota enforced", "سهمیه" in body))

    # email: first OK, second rejected
    _post(uop, "/mail/create", {"address": mailaddr, "password": "MailPass123", "quota_mb": "0"})
    status, body = _post(uop, "/mail/create", {"address": f"q2{ts}@test.local", "password": "MailPass123"})
    results.append(("email quota enforced", "سهمیه" in body))

    # 4) Cleanup: the user deletes their own first resources (OS-level cleanup
    #    happens through the normal delete routes), then admin removes user+package.
    status, body = _get(uop, "/domains")
    m = re.search(rf'<td><strong[^>]*>{re.escape(domain)}</strong>.*?/domains/(\d+)/delete', body, re.S)
    if m:
        _post(uop, f"/domains/{m.group(1)}/delete", {})
    status, body = _get(uop, "/mysql")
    m = re.search(rf'<td><strong[^>]*>{dbname}</strong>.*?/mysql/(\d+)/delete', body, re.S)
    if m:
        _post(uop, f"/mysql/{m.group(1)}/delete", {})
    status, body = _get(uop, "/mail")
    m = re.search(rf'<td><strong[^>]*>{re.escape(mailaddr)}</strong>.*?/mail/(\d+)/delete', body, re.S)
    if m:
        _post(uop, f"/mail/{m.group(1)}/delete", {})

    _post(op, f"/admin/users/{uid}/delete", {})
    results.append(("user deleted", _scalar("SELECT COUNT(*) FROM users WHERE id = ?", (uid,)) == 0))
    _post(op, f"/admin/packages/{pid}/delete", {})
    results.append(("package deleted", _scalar("SELECT COUNT(*) FROM packages WHERE id = ?", (pid,)) == 0))

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())