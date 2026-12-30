"""End-to-end tests for Phase 2: OS Patch Manager + Panel Snapshot & Self-Updater."""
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

    # 1) Admin can view /admin/updates
    s, b = _req(op, "/admin/updates")
    results.append(("GET /admin/updates -> 200", s == 200 and "مرکز به‌روزرسانی امن" in b))

    # 2) Non-admin blocked (403)
    _req(op, "/admin/users/create", "POST", {
        "username": "upduser1", "password": "Str0ngPass123", "role": "user",
    })
    uo = _opener()
    _login(uo, "upduser1", "Str0ngPass123")
    s_forbid, _ = _req(uo, "/admin/updates")
    results.append(("non-admin blocked (403)", s_forbid == 403))

    # 3) Enable unattended-upgrades
    s_auto, b_auto = _req(op, "/admin/updates/os/enable-auto", "POST", {})
    results.append(("enable unattended-upgrades", s_auto == 200 and "فعال" in b_auto))

    # 4) Apply security updates (simulated)
    s_sec, b_sec = _req(op, "/admin/updates/os/apply-security", "POST", {})
    results.append(("apply security updates", s_sec == 200 and "بروزرسانی شد" in b_sec))

    # 5) Create snapshot + self-update + rollback
    s_snap, b_snap = _req(op, "/admin/updates/panel/snapshot", "POST", {})
    m_snap = re.search(r"(snapshot_[0-9_]+\.zip)", b_snap)
    results.append(("panel snapshot created", s_snap == 200 and m_snap is not None))

    s_self, b_self = _req(op, "/admin/updates/panel/self-update", "POST", {})
    results.append(("panel self-update ok", s_self == 200 and "تایید" in b_self))

    if m_snap:
        s_rb, b_rb = _req(op, f"/admin/updates/panel/rollback/{m_snap.group(1)}", "POST", {})
        results.append(("panel rollback ok", s_rb == 200 and "بازگشت" in b_rb))

    # Cleanup upduser1
    _, ub = _req(op, "/admin/users")
    m_uid = re.search(r"<td>(\d+)</td>\s*<td><strong>upduser1</strong>", ub)
    if m_uid:
        _req(op, f"/admin/users/{m_uid.group(1)}/delete", "POST", {})

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
