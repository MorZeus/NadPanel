"""True end-to-end verification against the real VM (192.168.100.137).

Goes beyond panel state: proves nginx actually serves the domain, MariaDB
accepts the created DB user, and Dovecot accepts the created mailbox via IMAP.
Run with the panel server up in HP_SYSOPS_MODE=ssh.
"""
from __future__ import annotations

import imaplib
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

import paramiko

BASE = "http://127.0.0.1:8000"
SSH_HOST = os.getenv("HP_SSH_HOST", "192.168.100.137")
SSH_USER = os.getenv("HP_SSH_USER", "netadmin")

TS = int(time.time())
DOMAIN = f"e2e{TS}.test"
DBNAME = f"e2e{TS}"
DBUSER = f"{DBNAME[:16]}_u"
DBPASS = "E2ePass123!"
MAILBOX = f"e2e{TS}@e2e.test"
MAILPASS = "MailE2e123!"


def _opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))


def _get(opener, path):
    try:
        with opener.open(BASE + path, timeout=15) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _post(opener, path, fields):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(BASE + path, data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=30) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _ssh(cmd: str, sudo: bool = False) -> str:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(SSH_HOST, username=SSH_USER, timeout=15,
                      allow_agent=False, look_for_keys=True)
        full = f"sudo -n sh -c '{cmd}'" if sudo else cmd
        _, out, err = client.exec_command(full, timeout=30)
        return out.read().decode(errors="replace")
    finally:
        client.close()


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

    # --- 1) Domain: create via panel, verify nginx serves it -------------
    status, body = _post(op, "/domains/create", {"domain": DOMAIN, "php_version": "8.1"})
    results.append(("panel: domain created", "اضافه شد" in body))

    vhost_exists = _ssh(f"test -f /etc/nginx/sites-available/{DOMAIN} && echo YES")
    results.append(("vm: vhost file exists", "YES" in vhost_exists))
    webroot_index = _ssh(f"test -f /var/www/{DOMAIN}/public_html/index.html && echo YES")
    results.append(("vm: webroot index exists", "YES" in webroot_index))

    # nginx must answer for the domain (Host header) from the VM itself.
    curl_out = _ssh(f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Host: {DOMAIN}' http://127.0.0.1/")
    results.append(("vm: nginx serves domain (HTTP 200)", curl_out.strip() == "200"))

    # PHP must execute: drop a phpinfo probe and fetch it.
    _ssh(f"printf '<?php echo \"HP-E2E-OK\"; ?>' | sudo -n tee /var/www/{DOMAIN}/public_html/probe.php >/dev/null")
    php_out = _ssh(f"curl -s -H 'Host: {DOMAIN}' http://127.0.0.1/probe.php")
    results.append(("vm: php-fpm executes probe.php", "HP-E2E-OK" in php_out))

    # --- 2) MySQL: create via panel, verify real connection -------------
    status, body = _post(op, "/mysql/create", {"name": DBNAME, "password": DBPASS})
    results.append(("panel: mysql db created", "ساخته شد" in body))

    show_dbs = _ssh('mysql -N -e "SHOW DATABASES;"', sudo=True)
    results.append(("vm: database exists in mariadb", DBNAME in show_dbs))

    # Connect AS the created DB user with its password (proves grants work).
    conn_test = _ssh(
        f"mysql -u {DBUSER} -p'{DBPASS}' -N -e 'SELECT 1;' {DBNAME} 2>&1"
    )
    results.append(("vm: db user can connect", "1" in conn_test))

    # --- 3) Mail: create via panel, verify IMAP login -------------------
    status, body = _post(op, "/mail/create", {"address": MAILBOX, "password": MAILPASS})
    results.append(("panel: mailbox created", "ساخته شد" in body))

    users_file = _ssh(f"sudo -n grep -c '^e2e{TS}@' /etc/dovecot/users || true")
    results.append(("vm: dovecot user entry present", users_file.strip() != "0" and users_file.strip() != ""))

    try:
        imap = imaplib.IMAP4(SSH_HOST, 143)
        imap.login(MAILBOX, MAILPASS)
        imap.logout()
        results.append(("vm: IMAP login works", True))
    except Exception as exc:
        results.append((f"vm: IMAP login works ({exc})", False))

    # --- 4) Cleanup via panel, verify removal ---------------------------
    status, body = _get(op, "/domains")
    m = re.search(r"<td>(\d+)</td>\s*<td><strong>" + re.escape(DOMAIN) + r"</strong>", body)
    if m:
        _post(op, f"/domains/{m.group(1)}/delete", {})
    gone = _ssh(f"test -f /etc/nginx/sites-available/{DOMAIN} && echo YES || echo NO")
    results.append(("cleanup: vhost removed", "NO" in gone))

    status, body = _get(op, "/mysql")
    m = re.search(rf"/mysql/(\d+)/delete", body)
    if m:
        _post(op, f"/mysql/{m.group(1)}/delete", {})
    dbs = _ssh("mysql -N -e 'SHOW DATABASES;'", sudo=True)
    results.append(("cleanup: database dropped", DBNAME not in dbs))

    status, body = _get(op, "/mail")
    m = re.search(rf"/mail/(\d+)/delete", body)
    if m:
        _post(op, f"/mail/{m.group(1)}/delete", {})
    cnt = _ssh(f"sudo -n grep -c '^e2e{TS}@' /etc/dovecot/users 2>/dev/null || true")
    first = (cnt.strip().splitlines() or ["0"])[0].strip()
    results.append(("cleanup: mailbox removed", first in ("0", "")))

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())