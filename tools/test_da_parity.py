"""End-to-end tests for full DirectAdmin v1.716 parity features."""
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

    # 1) Access Level Switcher (Reseller & User Level)
    s_res, b_res = _req(op, "/?level=reseller")
    results.append(("Reseller Level dashboard", s_res == 200 and "ابزارهای ریسلر" in b_res))
    s_usr, b_usr = _req(op, "/?level=user")
    results.append(("User Level dashboard", s_usr == 200 and "حساب شما" in b_usr))

    # 2) Login History & SSH Keys
    s_lh, b_lh = _req(op, "/user/login-history")
    results.append(("Login History -> 200", s_lh == 200 and "login.ok" in b_lh))
    s_sk, b_sk = _req(op, "/ssh-keys/add", "POST", {
        "comment": "da-test-key",
        "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyForParitySuite",
    })
    results.append(("SSH Key added", s_sk == 200 and "da-test-key" in b_sk))
    m_kid = re.search(r"/ssh-keys/(\d+)/delete", b_sk)
    if m_kid:
        _req(op, f"/ssh-keys/{m_kid.group(1)}/delete", "POST", {})

    # 3) Mail Catch-All, Vacation, Spam Filters, MX Templates
    _req(op, "/domains/create", "POST", {"domain": "daparity.test", "php_version": "8.1"})
    s_ca, b_ca = _req(op, "/mail/catchall/save", "POST", {
        "domain": "daparity.test", "mode": "forward", "target_email": "boss@daparity.test",
    })
    results.append(("Catch-All saved", s_ca == 200 and "boss@daparity.test" in b_ca))
    s_vac, b_vac = _req(op, "/mail/vacations/create", "POST", {
        "address": "vac@daparity.test", "subject": "Away", "body": "Back soon", "start_date": "2026-12-29", "end_date": "2027-01-02",
    })
    results.append(("Vacation message saved", s_vac == 200 and "vac@daparity.test" in b_vac))
    s_sp, b_sp = _req(op, "/mail/spam/create", "POST", {
        "filter_type": "domain", "value": "spammer.test", "action": "drop",
    })
    results.append(("Spam filter saved", s_sp == 200 and "spammer.test" in b_sp))
    s_mx, b_mx = _req(op, "/mail/mx/apply", "POST", {"domain": "daparity.test", "template": "google"})
    results.append(("MX template applied", s_mx == 200 and "google" in b_mx))

    # 4) Protected Dirs, Hotlink Protection, MIME Types
    s_pd, b_pd = _req(op, "/domains/protected-dirs/create", "POST", {
        "domain": "daparity.test", "rel_path": "/secret", "auth_user": "secusr", "auth_pass": "Str0ngPass!",
    })
    results.append(("Protected directory created", s_pd == 200 and "/secret" in b_pd))
    s_hl, b_hl = _req(op, "/domains/hotlink/save", "POST", {
        "domain": "daparity.test", "enabled": "1", "extensions": "jpg,png", "allowed_hosts": "daparity.test",
    })
    results.append(("Hotlink protection saved", s_hl == 200 and "daparity.test" in b_hl))
    s_mt, b_mt = _req(op, "/domains/mime-types/create", "POST", {
        "mime_type": "application/wasm", "extensions": ".wasm",
    })
    results.append(("MIME type created", s_mt == 200 and "application/wasm" in b_mt))

    # 5) ModSecurity WAF + Multi-Server + Complete Stats
    s_ms, b_ms = _req(op, "/admin/security/modsec/skip", "POST", {"rule_id": "942100", "comment": "test skip"})
    results.append(("ModSecurity skip rule added", s_ms == 200 and "942100" in b_ms))
    s_srv, b_srv = _req(op, "/admin/multi-server/add", "POST", {
        "ip": "192.168.100.200", "port": "8000", "username": "admin", "use_ssl": "1",
    })
    results.append(("Multi-Server node added", s_srv == 200 and "192.168.100.200" in b_srv))
    m_sid = re.search(r"/admin/multi-server/(\d+)/delete", b_srv)
    if m_sid:
        _req(op, f"/admin/multi-server/{m_sid.group(1)}/delete", "POST", {})

    # Cleanup domain
    _, db_b = _req(op, "/domains")
    m_did = re.search(r"<td>(\d+)</td>\s*<td><strong>daparity\.test</strong>", db_b)
    if m_did:
        _req(op, f"/domains/{m_did.group(1)}/delete", "POST", {})

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
