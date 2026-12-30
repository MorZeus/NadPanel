"""End-to-end tests for Login Keys, Custom Nginx Vhost, System Backup, and Admin Web Console."""
from __future__ import annotations

import re
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

BASE = "http://127.0.0.1:8000"


def _opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))


def _req(opener, path, method="GET", fields=None):
    data = urllib.parse.urlencode(fields).encode() if fields is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if fields is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _login(opener, user="admin", pw="TestPass123!"):
    return _req(opener, "/login", "POST", {"username": user, "password": pw})


def main() -> int:
    results = []
    op = _opener()
    _login(op)

    # 1) Login Keys
    s_lk, b_lk = _req(op, "/login-keys/create", "POST", {
        "key_name": "ci-login-key", "allow_cmds": "ALL_USER", "ttl_days": "14",
    })
    results.append(("Login Key created", s_lk == 200 and "lk_" in b_lk))
    m_kid = re.search(r"/login-keys/(\d+)/delete", b_lk)
    if m_kid:
        _req(op, f"/login-keys/{m_kid.group(1)}/delete", "POST", {})

    # 2) Custom Nginx Vhost
    _req(op, "/domains/create", "POST", {"domain": "daextra.test", "php_version": "8.1"})
    _, db_b = _req(op, "/domains")
    m_did = re.search(r"<td>(\d+)</td>\s*<td><strong>daextra\.test</strong>", db_b)
    if m_did:
        did = m_did.group(1)
        s_cn, b_cn = _req(op, "/domains/custom-nginx/save", "POST", {"domain_id": did, "directives": "client_max_body_size 64M;"})
        results.append(("Custom Nginx directives saved", s_cn == 200 and "ذخیره شد" in b_cn))
        _req(op, f"/domains/{did}/delete", "POST", {})

    # 3) System Backup + Audited Web Console
    s_sb, b_sb = _req(op, "/admin/tools/system-backup", "POST", {})
    results.append(("System Backup created", s_sb == 200 and "بکاپ سیستمی" in b_sb))
    s_con, b_con = _req(op, "/admin/tools/console", "POST", {"command": "uptime"})
    results.append(("Admin Web Console executed", s_con == 200 and "uptime" in b_con))

    # 4) Show All Users search & User Details save (comments, limit, nameservers)
    s_uq, b_uq = _req(op, "/admin/users?q=admin")
    results.append(("Show All Users search works", s_uq == 200 and "admin" in b_uq))
    s_uc, b_uc = _req(op, "/admin/users/1/details/save", "POST", {"action": "comments", "comments": "VIP user"})
    results.append(("User Details comments saved", s_uc == 200 and "VIP user" in b_uc))

    # 5) Admin Backup/Transfer
    s_ab, b_ab = _req(op, "/admin/backup")
    results.append(("GET /admin/backup -> 200", s_ab == 200 and "Create Backup" in b_ab or "ساخت بکاپ" in b_ab))
    s_abs, b_abs = _req(op, "/admin/backup/settings", "POST", {"notify_msg": "1", "local_ns": "1"})
    results.append(("Admin Backup settings saved", s_abs == 200))

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
