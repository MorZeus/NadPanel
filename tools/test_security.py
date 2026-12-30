"""End-to-end tests for Phase 1 Security: headers, CSRF, 2FA TOTP, sessions, API tokens, and /admin/security."""
from __future__ import annotations

import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

sys.path.insert(0, ".")
from app import totp

BASE = "http://127.0.0.1:8000"


def _opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))


def _req(opener, path, method="GET", fields=None, headers=None):
    data = urllib.parse.urlencode(fields).encode() if fields is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if fields is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, r.read().decode(errors="replace"), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace"), dict(e.headers)


def _login(opener, user="admin", pw="TestPass123!"):
    return _req(opener, "/login", "POST", {"username": user, "password": pw})


def main() -> int:
    results = []
    op = _opener()
    status, body, hdrs = _req(op, "/login")
    h_lower = {k.lower(): v for k, v in hdrs.items()}
    results.append((
        "security headers present",
        status == 200
        and h_lower.get("x-frame-options") == "DENY"
        and h_lower.get("x-content-type-options") == "nosniff"
        and "default-src 'self'" in h_lower.get("content-security-policy", ""),
    ))

    # Login
    status, body, _ = _login(op)
    results.append(("admin login ok", status == 200 and "داشبورد" in body))

    # CSRF blocks cross-site Sec-Fetch-Site and mismatched Origin
    s_cross, _, _ = _req(op, "/user/profile/sessions/revoke-others", "POST", {}, {"Sec-Fetch-Site": "cross-site"})
    results.append(("CSRF blocks Sec-Fetch-Site=cross-site (403)", s_cross == 403))

    s_orig, _, _ = _req(op, "/user/profile/sessions/revoke-others", "POST", {}, {"Origin": "https://evil.example"})
    results.append(("CSRF blocks mismatched Origin (403)", s_orig == 403))

    # Create a dedicated test user for 2FA + API token tests so admin stays unaffected
    _req(op, "/admin/users/create", "POST", {
        "username": "secuser1", "password": "Str0ngPass123", "role": "user", "email": "sec@example.com",
    })
    uo = _opener()
    _login(uo, "secuser1", "Str0ngPass123")

    # Non-admin cannot access /admin/security
    s_forbid, _, _ = _req(uo, "/admin/security")
    results.append(("non-admin blocked from /admin/security (403)", s_forbid == 403))

    # 2FA setup flow
    s_2fa, body_2fa, _ = _req(uo, "/user/profile/2fa/start", "POST", {})
    m_sec = re.search(r'name="secret" value="([A-Z2-7]+)"', body_2fa)
    results.append(("2FA start generates secret", s_2fa == 200 and m_sec is not None))
    if m_sec:
        secret = m_sec.group(1)
        code = totp._totp_at(secret, int(__import__("time").time() // 30))
        s_conf, body_conf, _ = _req(uo, "/user/profile/2fa/confirm", "POST", {"secret": secret, "code": code})
        results.append(("2FA confirm activates + shows recovery codes", s_conf == 200 and "فعال شد" in body_conf))

        # Login now requires 2FA step
        uo2 = _opener()
        s_l1, b_l1, _ = _login(uo2, "secuser1", "Str0ngPass123")
        m_pt = re.search(r'name="pending_token" value="([^"]+)"', b_l1)
        results.append(("login prompts for 2FA", s_l1 == 200 and m_pt is not None))
        if m_pt:
            code2 = totp._totp_at(secret, int(__import__("time").time() // 30))
            s_l2, b_l2, _ = _req(uo2, "/login/2fa", "POST", {"pending_token": m_pt.group(1), "code": code2})
            results.append(("2FA login succeeds -> dashboard", s_l2 == 200 and "داشبورد" in b_l2))

        # Disable 2FA
        s_dis, b_dis, _ = _req(uo, "/user/profile/2fa/disable", "POST", {"password": "Str0ngPass123"})
        results.append(("2FA disable succeeds", s_dis == 200 and "غیرفعال شد" in b_dis))

    # API Token create + Bearer auth
    s_tok, b_tok, _ = _req(uo, "/user/profile/tokens/create", "POST", {"name": "ci-test", "scopes": "read", "ttl_days": "30"})
    m_tok = re.search(r"(hp_[a-f0-9]+_[A-Za-z0-9_-]+)", b_tok)
    results.append(("API token created", s_tok == 200 and m_tok is not None))
    if m_tok:
        raw_tok = m_tok.group(1)
        s_api, b_api, _ = _req(_opener(), "/", "GET", headers={"Authorization": f"Bearer {raw_tok}"})
        results.append(("Bearer API token authenticates GET /", s_api == 200 and "داشبورد" in b_api))

    # Admin Security Center & UFW / Hardening
    s_sec, b_sec, _ = _req(op, "/admin/security")
    results.append(("GET /admin/security -> 200", s_sec == 200 and "مرکز امنیت" in b_sec))
    s_fw, b_fw, _ = _req(op, "/admin/security/firewall/allow", "POST", {"port": "8443", "proto": "tcp", "source_ip": ""})
    results.append(("firewall allow 8443/tcp", s_fw == 200 and "8443/tcp" in b_fw))

    # Cleanup secuser1
    _, users_body, _ = _req(op, "/admin/users")
    m_uid = re.search(r"<td>(\d+)</td>\s*<td><strong>secuser1</strong>", users_body)
    if m_uid:
        _req(op, f"/admin/users/{m_uid.group(1)}/delete", "POST", {})

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
