"""End-to-end tests for Phase 4-5: Mail forwarders/autoresponders/SPF-DMARC/queue, File zip/extract/search, Backup restore."""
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

    # 1) Mail Forwarders, Autoresponders, SPF/DMARC, Admin Queue Flush
    s_fw, b_fw = _req(op, "/mail/forwarders/create", "POST", {
        "source_address": "info@p45.test", "destination_address": "dest@p45.test",
    })
    results.append(("create email forwarder", s_fw == 200 and "info@p45.test" in b_fw))

    s_ar, b_ar = _req(op, "/mail/autoresponders/create", "POST", {
        "address": "support@p45.test", "subject": "Auto Reply", "body": "We received your email.",
    })
    results.append(("create autoresponder", s_ar == 200 and "support@p45.test" in b_ar))

    _req(op, "/domains/create", "POST", {"domain": "p45.test", "php_version": "8.1"})
    s_dns, b_dns = _req(op, "/mail/dns-auth/apply", "POST", {"domain": "p45.test"})
    results.append(("apply SPF & DMARC", s_dns == 200 and "SPF" in b_dns))

    s_q, b_q = _req(op, "/mail/queue/flush", "POST", {})
    results.append(("admin mail queue flush", s_q == 200 and "Flush" in b_q))

    # 2) File Manager: save text file -> compress -> search -> extract -> delete
    _req(op, "/files/save", "POST", {"path": "p45_note.txt", "content": "hello hostpanel"})
    s_zip, b_zip = _req(op, "/files/compress", "POST", {"path": "p45_note.txt", "dir": ""})
    results.append(("compress file to zip", s_zip == 200 and "p45_note.txt.zip" in b_zip))

    s_srch, b_srch = _req(op, "/files?q=p45_note")
    results.append(("search files", s_srch == 200 and "p45_note.txt.zip" in b_srch))

    _req(op, "/files/delete", "POST", {"path": "p45_note.txt", "dir": ""})
    s_ext, b_ext = _req(op, "/files/extract", "POST", {"path": "p45_note.txt.zip", "dir": ""})
    results.append(("extract zip restores file", s_ext == 200 and "p45_note.txt" in b_ext))

    _req(op, "/files/delete", "POST", {"path": "p45_note.txt", "dir": ""})
    _req(op, "/files/delete", "POST", {"path": "p45_note.txt.zip", "dir": ""})

    # 3) Backup create + restore + delete
    s_bk, b_bk = _req(op, "/backup/create", "POST", {"kind": "webroot", "target": "p45.test"})
    m_bk = re.search(r"/backup/(\d+)/restore", b_bk)
    results.append(("backup created with restore button", s_bk == 200 and m_bk is not None))
    if m_bk:
        bid = m_bk.group(1)
        s_res, b_res = _req(op, f"/backup/{bid}/restore", "POST", {})
        results.append(("backup restore ok", s_res == 200 and "بازگردانی" in b_res))
        _req(op, f"/backup/{bid}/delete", "POST", {})

    # Cleanup p45.test domain
    _, db_b = _req(op, "/domains")
    m_did = re.search(r"<td>(\d+)</td>\s*<td><strong>p45\.test</strong>", db_b)
    if m_did:
        _req(op, f"/domains/{m_did.group(1)}/delete", "POST", {})

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
