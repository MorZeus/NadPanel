"""End-to-end test for admin user management (create/list/role/disable/delete)."""
from __future__ import annotations

import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

BASE = "http://127.0.0.1:8000"


def _opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))


def _get(opener, path):
    try:
        with opener.open(BASE + path, timeout=10) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _post(opener, path, fields):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(BASE + path, data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _login(opener, user="admin", pw="TestPass123!"):
    _post(opener, "/login", {"username": user, "password": pw})


def _extract_user_id(body, username):
    # Table row layout: <td>ID</td>\n<td><strong>USERNAME</strong></td>
    m = re.search(rf"<td>(\d+)</td>\s*<td><strong>{re.escape(username)}</strong>", body)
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
    opener = _opener()
    _login(opener)

    # 1) Admin can view the users page.
    status, body = _get(opener, "/admin/users")
    results.append(("GET /admin/users -> 200", status == 200 and "مدیریت کاربران" in body))

    # 2) Non-admin cannot view (403). Use a fresh session logged in as a normal user.
    #    (We create a user first, then log in as them and check 403.)

    # 3) Create a user.
    status, body = _post(opener, "/admin/users/create", {
        "username": "testuser1", "password": "Str0ngPass123", "role": "user", "email": "t1@example.com",
    })
    results.append(("create user -> success", "ساخته شد" in body or status in (200, 303)))

    # 4) Created user appears in list.
    status, body = _get(opener, "/admin/users")
    results.append(("user appears in list", "testuser1" in body))

    # 5) Duplicate username rejected.
    status, body = _post(opener, "/admin/users/create", {
        "username": "testuser1", "password": "Str0ngPass123", "role": "user",
    })
    results.append(("duplicate rejected", "قبلاً وجود دارد" in body))

    # 6) Invalid username rejected.
    status, body = _post(opener, "/admin/users/create", {
        "username": "BAD NAME!", "password": "Str0ngPass123", "role": "user",
    })
    results.append(("invalid username rejected", "نامعتبر" in body))

    # 7) New user can log in.
    uo = _opener()
    _login(uo, "testuser1", "Str0ngPass123")
    status, body = _get(uo, "/")
    results.append(("new user can log in", status == 200 and "داشبورد" in body))

    # 8) New user CANNOT access admin users page (403).
    status, body = _get(uo, "/admin/users")
    results.append(("non-admin blocked (403)", status == 403))

    # 9) Find the new user's id and test role change + delete by admin.
    status, body = _get(opener, "/admin/users")
    uid = _extract_user_id(body, "testuser1")
    results.append(("located user id", uid is not None))
    if uid:
        status, body = _post(opener, f"/admin/users/{uid}/role", {"role": "reseller"})
        results.append(("role change ok", "تغییر کرد" in body))
        status, body = _get(opener, "/admin/users")
        results.append(("role reflected in list", "reseller" in body))
        status, body = _post(opener, f"/admin/users/{uid}/delete", {})
        results.append(("delete ok", "حذف شد" in body))
        status, body = _get(opener, "/admin/users")
        results.append(("user gone after delete", "testuser1" not in body))

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
