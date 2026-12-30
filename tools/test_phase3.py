"""End-to-end tests for Phase 3: Admin Tools, Tickets, Plugin Manager, Subdomains, Redirects, Pointers, PHP Selector."""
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

    # 1) Admin Tools page + config save + settings save
    s, b = _req(op, "/admin/tools")
    results.append(("GET /admin/tools -> 200", s == 200 and "ابزارهای مدیریت سرور" in b))
    s_cfg, b_cfg = _req(op, "/admin/tools/config/save", "POST", {"cfg_key": "nginx.conf", "content": "# test\nworker_processes auto;\n"})
    results.append(("save nginx.conf", s_cfg == 200 and "ذخیره شد" in b_cfg))
    s_set, b_set = _req(op, "/admin/tools/settings/save", "POST", {"panel_title": "HostPanel", "admin_email": "ops@example.com", "enforce_2fa_admins": "0"})
    results.append(("save settings", s_set == 200 and "ذخیره شد" in b_set))

    # 2) Plugin Manager install + toggle + uninstall
    s_pl, b_pl = _req(op, "/admin/plugins/install", "POST", {
        "slug": "test-plugin", "name": "Test Plugin", "version": "1.0.0", "author": "QA", "description": "desc",
    })
    results.append(("install plugin", s_pl == 200 and "test-plugin" in b_pl))
    m_pid = re.search(r"/admin/plugins/(\d+)/toggle", b_pl)
    if m_pid:
        pid = m_pid.group(1)
        s_tog, b_tog = _req(op, f"/admin/plugins/{pid}/toggle", "POST", {})
        results.append(("toggle plugin", s_tog == 200 and "تغییر کرد" in b_tog))
        s_un, b_un = _req(op, f"/admin/plugins/{pid}/uninstall", "POST", {})
        results.append(("uninstall plugin", s_un == 200 and "حذف شد" in b_un))

    # 3) Tickets + tenant isolation
    _req(op, "/admin/users/create", "POST", {"username": "tktuser1", "password": "Str0ngPass123", "role": "user"})
    _req(op, "/admin/users/create", "POST", {"username": "tktuser2", "password": "Str0ngPass123", "role": "user"})
    u1, u2 = _opener(), _opener()
    _login(u1, "tktuser1", "Str0ngPass123")
    _login(u2, "tktuser2", "Str0ngPass123")

    s_t, b_t = _req(u1, "/tickets/create", "POST", {"subject": "Help needed", "priority": "high", "body": "Please check"})
    results.append(("user creates ticket", s_t == 200 and "Help needed" in b_t))
    m_tid = re.search(r"#(\d+) — Help needed", b_t)
    if m_tid:
        tid = m_tid.group(1)
        s_iso, _ = _req(u2, f"/tickets/{tid}")
        results.append(("other user blocked from ticket (404)", s_iso == 404))
        s_rep, b_rep = _req(op, f"/tickets/{tid}/reply", "POST", {"body": "Admin checked it"})
        results.append(("admin replies to ticket", s_rep == 200 and "Admin checked it" in b_rep))
        s_cls, b_cls = _req(u1, f"/tickets/{tid}/close", "POST", {})
        results.append(("user closes ticket", s_cls == 200 and "closed" in b_cls))

    # 4) Subdomain, PHP change, Redirect, Pointer
    _req(u1, "/domains/create", "POST", {"domain": "p3dom.test", "php_version": "8.1"})
    _, db_body = _req(u1, "/domains")
    m_did = re.search(r"<td>(\d+)</td>\s*<td><strong>p3dom\.test</strong>", db_body)
    if m_did:
        did = m_did.group(1)
        s_sub, b_sub = _req(u1, "/domains/subdomains/create", "POST", {"domain_id": did, "sublabel": "blog", "php_version": "8.3"})
        results.append(("create subdomain blog.p3dom.test", s_sub == 200 and "blog.p3dom.test" in b_sub))
        s_php, b_php = _req(u1, f"/domains/{did}/php", "POST", {"php_version": "8.2"})
        results.append(("change PHP to 8.2", s_php == 200 and "8.2" in b_php))
        s_red, b_red = _req(u1, "/domains/redirects/create", "POST", {
            "domain_id": did, "source_path": "/old", "target_url": "https://p3dom.test/new", "code": "301",
        })
        results.append(("create redirect", s_red == 200 and "https://p3dom.test/new" in b_red))
        s_ptr, b_ptr = _req(u1, "/domains/pointers/create", "POST", {"domain_id": did, "alias_domain": "p3alias.test"})
        results.append(("create domain pointer", s_ptr == 200 and "p3alias.test" in b_ptr))

    # Cleanup users
    _, ub = _req(op, "/admin/users")
    for uname in ("tktuser1", "tktuser2"):
        m_u = re.search(rf"<td>(\d+)</td>\s*<td><strong>{uname}</strong>", ub)
        if m_u:
            _req(op, f"/admin/users/{m_u.group(1)}/delete", "POST", {})

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
