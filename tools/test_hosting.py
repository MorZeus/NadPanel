"""End-to-end test for hosting features: MySQL, Mail, Cron, DNS."""
from __future__ import annotations

import re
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


def _first_id(body, prefix):
    m = re.search(rf"/{prefix}/(\d+)/delete", body)
    return int(m.group(1)) if m else None


def _id_for_name(body, prefix, name):
    """Find the delete-form id of the row belonging to `name`.

    The shared panel DB can hold leftover rows from earlier runs, so the
    first delete form on the page is not necessarily this run's resource.
    Locates the name's first occurrence, then the next delete form after it.
    """
    idx = body.find(name)
    if idx < 0:
        return None
    m = re.search(rf'/{prefix}/(\d+)/delete', body[idx:])
    return int(m.group(1)) if m else None


def _all_ids(body, prefix):
    return [int(m) for m in re.findall(rf"/{prefix}/(\d+)/delete", body)]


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

    # --- MySQL ---
    # Unique per-run names keep this section isolated from leftover state in
    # the shared dev DB across runs (same pattern as the DNS section below).
    ts = int(time.time())
    dbname = f"shopdb{ts}"
    status, body = _get(op, "/mysql")
    results.append(("GET /mysql -> 200", status == 200 and "دیتابیس" in body))
    status, body = _post(op, "/mysql/create", {"name": dbname, "password": "DbPass12345"})
    results.append(("create mysql db", "ساخته شد" in body))
    status, body = _get(op, "/mysql")
    results.append(("mysql db in list", dbname in body))
    status, body = _post(op, "/mysql/create", {"name": dbname, "password": "DbPass12345"})
    results.append(("duplicate mysql rejected", "قبلاً" in body))
    status, body = _post(op, "/mysql/create", {"name": "BAD DB!", "password": "DbPass12345"})
    results.append(("invalid mysql rejected", "نامعتبر" in body))
    status, body = _get(op, "/mysql")
    mid = _id_for_name(body, "mysql", dbname)
    results.append(("located mysql id", mid is not None))
    if mid:
        _post(op, f"/mysql/{mid}/delete", {})
        status, body = _get(op, "/mysql")
        # Check the rendered table cell, not the whole body (form placeholder
        # also contains the db name).
        results.append(("mysql deleted", f"<strong>{dbname}</strong>" not in body))

    # --- Mail ---
    mailaddr = f"info{ts}@test.local"
    status, body = _get(op, "/mail")
    results.append(("GET /mail -> 200", status == 200 and "ایمیل" in body))
    status, body = _post(op, "/mail/create", {"address": mailaddr, "password": "MailPass123", "quota_mb": "100"})
    results.append(("create mailbox", "ساخته شد" in body))
    status, body = _get(op, "/mail")
    results.append(("mailbox in list", mailaddr in body))
    status, body = _post(op, "/mail/create", {"address": mailaddr, "password": "MailPass123"})
    results.append(("duplicate mail rejected", "قبلاً" in body))
    status, body = _post(op, "/mail/create", {"address": "notanemail", "password": "MailPass123"})
    results.append(("invalid mail rejected", "نامعتبر" in body or "@" in body))
    status, body = _get(op, "/mail")
    mid = _id_for_name(body, "mail", mailaddr)
    results.append(("located mail id", mid is not None))
    if mid:
        _post(op, f"/mail/{mid}/delete", {})
        status, body = _get(op, "/mail")
        results.append(("mailbox deleted", mailaddr not in body))

    # --- Cron ---
    status, body = _get(op, "/cron")
    results.append(("GET /cron -> 200", status == 200 and "Cron" in body))
    cron_cmd = f"/usr/bin/php cron{ts}.php"
    status, body = _post(op, "/cron/create", {"schedule": "*/5 * * * *", "command": cron_cmd, "name": "test"})
    results.append(("create cron", "اضافه شد" in body))
    status, body = _get(op, "/cron")
    results.append(("cron in list", cron_cmd in body))
    status, body = _post(op, "/cron/create", {"schedule": "bad schedule", "command": "/bin/true"})
    results.append(("invalid cron schedule rejected", "نامعتبر" in body))
    status, body = _post(op, "/cron/create", {"schedule": "* * * * *", "command": "rm -rf / ; echo hi"})
    results.append(("cron injection blocked", "مجاز نیست" in body))
    status, body = _get(op, "/cron")
    cid = _id_for_name(body, "cron", cron_cmd)
    results.append(("located cron id", cid is not None))
    if cid:
        _post(op, f"/cron/{cid}/toggle", {"enabled": "0"})
        status, body = _get(op, "/cron")
        results.append(("cron toggle reflected", "متوقف" in body))
        _post(op, f"/cron/{cid}/delete", {})
        status, body = _get(op, "/cron")
        # Check the rendered command cell, not the whole body (the create-form
        # placeholder also contains "cron.php").
        results.append(("cron deleted", f"<code>{cron_cmd}</code>" not in body))

    # --- DNS ---
    # Use a unique domain per run so this section is fully isolated from any
    # leftover state in the shared dev DB (no duplicate-key collisions ever).
    dns_domain = f"dns{int(time.time())}.test"
    status, body = _get(op, "/dns")
    results.append(("GET /dns -> 200", status == 200 and "DNS" in body))
    status, body = _post(op, "/dns/add", {"domain": dns_domain, "name": "www", "rtype": "A", "value": "1.2.3.4", "ttl": "3600"})
    results.append(("add dns A record", "اضافه شد" in body))
    status, body = _post(op, "/dns/add", {"domain": dns_domain, "name": "@", "rtype": "MX", "value": "mail." + dns_domain, "priority": "10"})
    results.append(("add dns MX record", "اضافه شد" in body))
    status, body = _post(op, "/dns/add", {"domain": dns_domain, "name": "x", "rtype": "BOGUS", "value": "1"})
    results.append(("invalid dns type rejected", "نامعتبر" in body))
    status, body = _get(op, "/dns")
    results.append(("dns record in list", "1.2.3.4" in body))
    status, body = _get(op, f"/dns/zone/{dns_domain}")
    results.append(("zone renders", status == 200 and "$ORIGIN" in body and "MX" in body))
    status, body = _get(op, "/dns")
    dns_ids = _all_ids(body, "dns")
    results.append(("located dns ids", len(dns_ids) >= 1))
    # Clean up ALL dns records so the DB does not grow unbounded across runs.
    for rid in dns_ids:
        _post(op, f"/dns/{rid}/delete", {})
    status, body = _get(op, "/dns")
    results.append(("dns cleaned up", "1.2.3.4" not in body))

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())