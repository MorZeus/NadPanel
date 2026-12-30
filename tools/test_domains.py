"""End-to-end test for domain management (create/list/duplicate/invalid/delete).

Mode-aware: in ``HP_SYSOPS_MODE=ssh`` the vhost/webroot existence checks are
performed on the remote host via paramiko; in dev mode they check the local
simulated paths.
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
from pathlib import Path

BASE = "http://127.0.0.1:8000"
SIM_VHOSTS = Path(__file__).resolve().parent.parent / "data" / "simulated" / "vhosts"
SIM_WWW = Path(__file__).resolve().parent.parent / "data" / "simulated" / "www"

MODE = os.getenv("HP_SYSOPS_MODE", "dev").strip().lower()
SSH_HOST = os.getenv("HP_SSH_HOST", "192.168.100.137")
SSH_USER = os.getenv("HP_SSH_USER", "netadmin")


def _remote_exists(path: str) -> bool:
    """Check a path on the remote host (ssh mode only)."""
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(SSH_HOST, username=SSH_USER, timeout=15,
                      allow_agent=False, look_for_keys=True)
        _, out, _ = client.exec_command(f"test -e {path} && echo YES || echo NO")
        return out.read().decode().strip() == "YES"
    finally:
        client.close()


def vhost_file_exists(name: str) -> bool:
    if MODE == "ssh":
        return _remote_exists(f"/etc/nginx/sites-available/{name}")
    return (SIM_VHOSTS / f"{name}.conf").exists()


def webroot_dir_exists(name: str) -> bool:
    if MODE == "ssh":
        return _remote_exists(f"/var/www/{name}/public_html")
    return (SIM_WWW / name / "public_html").is_dir()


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
    opener = _opener()
    _post(opener, "/login", {"username": "admin", "password": "TestPass123!"})

    # 1) Page loads.
    status, body = _get(opener, "/domains")
    results.append(("GET /domains -> 200", status == 200 and "دامنه" in body))

    # 2) Create a domain.
    status, body = _post(opener, "/domains/create", {"domain": "shop.test", "php_version": "8.1"})
    results.append(("create domain", "اضافه شد" in body))

    # 3) Appears in list; vhost + webroot created (remote in ssh mode).
    status, body = _get(opener, "/domains")
    results.append(("domain in list", "shop.test" in body))
    results.append(("vhost file created", vhost_file_exists("shop.test")))
    results.append(("webroot dir created", webroot_dir_exists("shop.test")))

    # 4) Duplicate rejected.
    status, body = _post(opener, "/domains/create", {"domain": "shop.test", "php_version": "8.1"})
    results.append(("duplicate rejected", "قبلاً" in body))

    # 5) Invalid domain rejected.
    status, body = _post(opener, "/domains/create", {"domain": "not valid!!", "php_version": "8.1"})
    results.append(("invalid domain rejected", "نامعتبر" in body))

    # 6) Delete the domain; vhost file removed.
    m = re.search(r"<td>(\d+)</td>\s*<td><strong>shop\.test</strong>", body)
    status, body = _get(opener, "/domains")
    m = re.search(r"<td>(\d+)</td>\s*<td><strong>shop\.test</strong>", body)
    results.append(("located domain id", m is not None))
    if m:
        did = m.group(1)
        status, body = _post(opener, f"/domains/{did}/delete", {})
        results.append(("delete domain", "حذف شد" in body))
        status, body = _get(opener, "/domains")
        results.append(("domain gone from list", "shop.test" not in body))
        results.append(("vhost file removed", not vhost_file_exists("shop.test")))

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())