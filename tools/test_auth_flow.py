"""End-to-end auth flow test against a running HostPanel instance.

Uses only the standard library (urllib + cookiejar) so it has no extra deps.
Run with the server already listening on BASE.
"""
from __future__ import annotations

import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

BASE = "http://127.0.0.1:8000"


def _opener() -> urllib.request.OpenerDirector:
    jar = CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def _get(opener, path):
    req = urllib.request.Request(BASE + path)
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, r.read().decode(errors="replace"), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace"), BASE + path


def _post_form(opener, path, fields):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(BASE + path, data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, r.read().decode(errors="replace"), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace"), BASE + path


def main() -> int:
    # Wait for the server to come up.
    for _ in range(30):
        try:
            _get(_opener(), "/login")
            break
        except Exception:
            time.sleep(0.5)
    else:
        print("FAIL: server never became reachable")
        return 1

    results = []

    # 1) Login page renders.
    status, body, _ = _get(_opener(), "/login")
    results.append(("GET /login -> 200", status == 200 and "ورود" in body))

    # 2) Wrong password -> 401 and error shown.
    opener_bad = _opener()
    status, body, _ = _post_form(opener_bad, "/login", {"username": "admin", "password": "wrong"})
    results.append(("POST /login wrong pass -> 401", status == 401))

    # 3) Correct credentials -> redirect to dashboard, session cookie set.
    opener_ok = _opener()
    status, body, url = _post_form(opener_ok, "/login", {"username": "admin", "password": "TestPass123!"})
    results.append(("POST /login good -> dashboard", status == 200 and "داشبورد" in body))

    # 4) Authenticated dashboard access works.
    status, body, _ = _get(opener_ok, "/")
    results.append(("GET / with session -> dashboard", status == 200 and "داشبورد" in body))

    # 5) Unauthenticated access to / redirects to login.
    status, body, url = _get(_opener(), "/")
    results.append(("GET / no session -> login redirect", "login" in url.lower()))

    # 6) Logout clears the session.
    status, body, url = _get(opener_ok, "/logout")
    status2, body2, url2 = _get(opener_ok, "/")
    results.append(("logout then / -> login", "login" in url2.lower()))

    ok = all(passed for _, passed in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
