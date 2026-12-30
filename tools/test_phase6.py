"""End-to-end tests for Phase 6: App Manager, One-Click WordPress, Log Viewer, Command Palette."""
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

    # 1) Command Palette + Dark Mode + DirectAdmin UI + Bilingual FA/EN switch
    s_dash, b_dash = _req(op, "/")
    results.append((
        "DirectAdmin UI & Command Palette rendered",
        s_dash == 200 and "hp-cmd-modal" in b_dash and "hp-theme-btn" in b_dash and "da-iconbar" in b_dash and 'dir="rtl"' in b_dash,
    ))
    s_en, b_en = _req(op, "/lang/en")
    results.append(("Switch to English (LTR) DirectAdmin UI", s_en == 200 and 'dir="ltr"' in b_en and "Server Management" in b_en))
    s_bk_en, b_bk_en = _req(op, "/backup")
    results.append(("Subpage /backup translates cleanly to English", s_bk_en == 200 and "Backup Management" in b_bk_en and "ساخت" not in b_bk_en))
    s_fa, b_fa = _req(op, "/lang/fa")
    results.append(("Switch back to Persian (RTL) DirectAdmin UI", s_fa == 200 and 'dir="rtl"' in b_fa and "مدیریت سرور" in b_fa))

    # 2) App Manager: create Node app -> deploy -> stop -> delete
    s_app, b_app = _req(op, "/apps/create", "POST", {
        "name": "p6-node-api", "runtime": "node", "domain": "", "port": "3005",
        "repo_url": "https://github.com/example/api.git", "branch": "main", "start_cmd": "npm start",
    })
    results.append(("create Node.js app", s_app == 200 and "p6-node-api" in b_app))
    m_aid = re.search(r"/apps/(\d+)/deploy", b_app)
    if m_aid:
        aid = m_aid.group(1)
        s_dep, b_dep = _req(op, f"/apps/{aid}/deploy", "POST", {})
        results.append(("deploy app -> running", s_dep == 200 and "running" in b_dep))
        s_stp, b_stp = _req(op, f"/apps/{aid}/stop", "POST", {})
        results.append(("stop app -> stopped", s_stp == 200 and "stopped" in b_stp))
        s_del, _ = _req(op, f"/apps/{aid}/delete", "POST", {})
        results.append(("delete app", s_del == 200))

    # 3) One-Click WordPress Installer
    _req(op, "/domains/create", "POST", {"domain": "p6wp.test", "php_version": "8.2"})
    s_wp, b_wp = _req(op, "/apps/install-wordpress", "POST", {"domain": "p6wp.test", "site_title": "WP Test"})
    results.append(("one-click WordPress install", s_wp == 200 and "وردپرس" in b_wp))
    m_wpid = re.search(r"/apps/(\d+)/delete", b_wp)
    if m_wpid:
        _req(op, f"/apps/{m_wpid.group(1)}/delete", "POST", {})

    # Cleanup p6wp.test domain
    _, db_b = _req(op, "/domains")
    m_did = re.search(r"<td>(\d+)</td>\s*<td><strong>p6wp\.test</strong>", db_b)
    if m_did:
        _req(op, f"/domains/{m_did.group(1)}/delete", "POST", {})

    # 4) Admin Log Viewer & User Details page
    s_log, b_log = _req(op, "/admin/logs?log_key=nginx_error")
    results.append(("GET /admin/logs -> 200", s_log == 200 and "nginx_error" in b_log))
    s_det, b_det = _req(op, "/admin/users/1/details")
    results.append(("GET /admin/users/1/details -> 200", s_det == 200 and "admin" in b_det))

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
