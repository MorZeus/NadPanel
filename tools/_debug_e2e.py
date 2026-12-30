"""Interactive debug: show raw responses for mysql/mail creation."""
from __future__ import annotations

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


def _opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))


def _post(opener, path, fields):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(BASE + path, data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=60) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _get(opener, path):
    try:
        with opener.open(BASE + path, timeout=15) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


op = _opener()
_post(op, "/login", {"username": "admin", "password": "TestPass123!"})

ts = int(time.time())
name = f"dbg{ts}"
status, body = _post(op, "/mysql/create", {"name": name, "password": "DbgPass123!"})
print("mysql/create status:", status)
print("mysql/create body tail:", body[-500:] if body else "(empty)")

status, body = _get(op, "/mysql")
print("mysql list contains", name, ":", name in body)

addr = f"dbg{ts}@dbg.test"
status, body = _post(op, "/mail/create", {"address": addr, "password": "DbgMail123!"})
print("mail/create status:", status)
print("mail/create body tail:", body[-500:] if body else "(empty)")

status, body = _get(op, "/mail")
print("mail list contains addr:", addr in body)
# Show how delete forms are rendered so cleanup regexes can be fixed.
import re
print("mail delete form pattern:", re.findall(r'/mail/\d+/delete', body)[:3])
status, body = _get(op, "/mysql")
print("mysql delete form pattern:", re.findall(r'/mysql/\d+/delete', body)[:3])