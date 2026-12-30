"""End-to-end test for domain SSL modes (self-signed focus).

Mode-aware: in HP_SYSOPS_MODE=ssh the test verifies real cert files on the
VM, that nginx serves HTTPS for the domain, and that HTTP redirects (301).
"""
from __future__ import annotations

import os
import re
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
MODE = os.getenv("HP_SYSOPS_MODE", "dev").strip().lower()
SSH_HOST = os.getenv("HP_SSH_HOST", "192.168.100.137")
SSH_USER = os.getenv("HP_SSH_USER", "netadmin")


def _opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))


def _get(opener, path):
    try:
        with opener.open(BASE + path, timeout=30) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _post(opener, path, fields):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(BASE + path, data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=120) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _ssh(script: str) -> str:
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(SSH_HOST, username=SSH_USER, timeout=15,
                      allow_agent=False, look_for_keys=True)
        _, out, err = client.exec_command("sudo -n sh", timeout=60)
        out.channel.settimeout(60)
        out.channel.sendall(script.encode() + b"\nexit\n")
        out.channel.shutdown_write()
        return out.read().decode(errors="replace") + err.read().decode(errors="replace")
    finally:
        client.close()


def _id_for_name(body: str, prefix: str, name: str):
    idx = body.find(name)
    if idx < 0:
        return None
    m = re.search(rf'/{prefix}/(\d+)/delete', body[idx:])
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
    op = _opener()
    _post(op, "/login", {"username": "admin", "password": "TestPass123!"})

    ts = int(time.time())
    domain = f"ssltest{ts}.test"

    # 1) Create domain.
    _post(op, "/domains/create", {"domain": domain, "php_version": "8.1"})
    status, body = _get(op, "/domains")
    did = _id_for_name(body, "domains", domain)
    results.append(("domain created & id located", did is not None))
    if did is None:
        print("FAIL  domain created & id located")
        print("SOME FAILED")
        return 1

    # 2) Enable self-signed SSL.
    status, body = _post(op, f"/domains/{did}/ssl", {"ssl_mode": "self"})
    results.append(("ssl self applied", "حالت SSL تغییر کرد" in body))

    # 3) DB badge reflects mode.
    status, body = _get(op, "/domains")
    results.append(("ssl mode shown in list", "self" in body))

    if MODE == "ssh":
        # 4) Real cert files exist on the host.
        out = _ssh(f"test -s /etc/nginx/ssl/{domain}/fullchain.pem && echo CERT_OK || echo CERT_MISSING; "
                   f"test -s /etc/nginx/ssl/{domain}/privkey.pem && echo KEY_OK || echo KEY_MISSING")
        results.append(("cert+key on host", "CERT_OK" in out and "KEY_OK" in out))

        # 5) nginx serves HTTPS for the domain (SNI via --resolve).
        out = _ssh(f"curl -sk --resolve {domain}:443:127.0.0.1 https://{domain}/ -o /dev/null -w '%{{http_code}}' || echo CURL_FAIL")
        results.append(("HTTPS responds", re.search(r"\b(200|301|302|403|404|50x?)\b", out) is not None))

        # 6) HTTP port 80 redirects to HTTPS (301) when SSL on.
        out = _ssh(f"curl -s --resolve {domain}:80:127.0.0.1 http://{domain}/ -o /dev/null -w '%{{http_code}}' || echo CURL_FAIL")
        results.append(("HTTP 301 redirect", "301" in out))
    else:
        # dev mode: vhost file rendered with ssl directives.
        from pathlib import Path
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from app import config
        vfile = config.DATA_DIR / "simulated" / "vhosts" / f"{domain}.conf"
        text = vfile.read_text(encoding="utf-8") if vfile.exists() else ""
        results.append(("vhost has 443 ssl", "listen 443 ssl" in text and "ssl_certificate" in text))
        results.append(("vhost redirects 80->https", "return 301 https://" in text))

    # 7) Invalid SSL mode rejected.
    status, body = _post(op, f"/domains/{did}/ssl", {"ssl_mode": "bogus"})
    results.append(("invalid ssl mode rejected", "نامعتبر" in body))

    # 8) Back to none: HTTP works again, no 443 block.
    status, body = _post(op, f"/domains/{did}/ssl", {"ssl_mode": "none"})
    results.append(("ssl none applied", "حالت SSL تغییر کرد" in body))
    if MODE == "ssh":
        out = _ssh(f"curl -s --resolve {domain}:80:127.0.0.1 http://{domain}/ -o /dev/null -w '%{{http_code}}' || echo CURL_FAIL")
        results.append(("HTTP serves after ssl off", re.search(r"\b(200|403|404)\b", out) is not None))
        out = _ssh(f"test -d /etc/nginx/ssl/{domain} && echo DIR_EXISTS || echo DIR_GONE")
        results.append(("cert dir removed", "DIR_GONE" in out))

    # 9) Cleanup domain.
    _post(op, f"/domains/{did}/delete", {})
    status, body = _get(op, "/domains")
    results.append(("domain deleted", f"<strong>{domain}</strong>" not in body and f"<strong dir=\"ltr\">{domain}</strong>" not in body))

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())