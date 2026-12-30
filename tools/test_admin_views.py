"""End-to-end test for profile, audit log, services status and packages pages."""
from __future__ import annotations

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

    # --- Profile ---
    status, body = _get(op, "/user/profile")
    results.append(("GET /user/profile -> 200", status == 200 and "پروفایل" in body))

    # Change password with wrong current password must be rejected.
    status, body = _post(op, "/user/profile/password",
                         {"current_password": "wrongpass", "new_password": "NewPass12345!"})
    results.append(("wrong current password rejected", "اشتباه" in body or "error" in body))

    # Change password correctly, then change back.
    status, body = _post(op, "/user/profile/password",
                         {"current_password": "TestPass123!", "new_password": "TempPass999!"})
    results.append(("password changed", "تغییر کرد" in body))
    status, body = _post(op, "/user/profile/password",
                         {"current_password": "TempPass999!", "new_password": "TestPass123!"})
    results.append(("password changed back", "تغییر کرد" in body))

    # --- Audit log ---
    status, body = _get(op, "/admin/audit")
    results.append(("GET /admin/audit -> 200", status == 200 and "Audit" in body))
    # We just performed logins; the audit log should contain login.ok entries.
    results.append(("audit has login entries", "login" in body))

    # --- Services status ---
    status, body = _get(op, "/admin/services")
    results.append(("GET /admin/services -> 200", status == 200 and "سرویس" in body))
    results.append(("services list rendered", "nginx" in body))

    # --- Packages ---
    status, body = _get(op, "/admin/packages")
    results.append(("GET /admin/packages -> 200", status == 200 and "پکیج" in body))

    pkg_name = f"pkg{int(time.time())}"
    _post(op, "/admin/packages/create",
          {"name": pkg_name, "disk_quota": "1024", "max_domains": "5",
           "max_mysql": "2", "max_email": "3", "is_default": "0"})
    status, body = _get(op, "/admin/packages")
    results.append(("package created", pkg_name in body))

    # Duplicate package name must be rejected: the name should appear in
    # exactly one table row (each row renders it twice: <strong> + confirm()).
    _post(op, "/admin/packages/create",
          {"name": pkg_name, "disk_quota": "0", "max_domains": "0",
           "max_mysql": "0", "max_email": "0", "is_default": "0"})
    status, body = _get(op, "/admin/packages")
    results.append(("duplicate package rejected",
                    body.count(f"<strong>{pkg_name}</strong>") == 1))

    # Delete the package we created.
    import re
    ids = re.findall(rf"/admin/packages/(\d+)/delete", body)
    target = None
    for pid in ids:
        # find the row containing our pkg_name and its delete id
        pass
    # Locate the delete id belonging to our package by scanning rows.
    row_m = re.search(rf"<tr>\s*<td>\d+</td>\s*<td><strong>{pkg_name}</strong>.*?/admin/packages/(\d+)/delete",
                      body, re.S)
    if row_m:
        target = row_m.group(1)
    if target:
        _post(op, f"/admin/packages/{target}/delete", {})
        status, body = _get(op, "/admin/packages")
        results.append(("package deleted", pkg_name not in body))
    else:
        results.append(("package deleted", False))

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())