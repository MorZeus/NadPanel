"""End-to-end test for the Backup feature (database + webroot backups).

Mode-aware: in HP_SYSOPS_MODE=ssh the test also verifies the backup file
exists on the remote host and is removed after deletion.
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
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _post(opener, path, fields):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(BASE + path, data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=120) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _remote_list(dir_path: str) -> list[str]:
    import paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(SSH_HOST, username=SSH_USER, timeout=15,
                      allow_agent=False, look_for_keys=True)
        _, out, _ = client.exec_command(f"sudo -n ls -1 {dir_path} 2>/dev/null || true")
        return [x for x in out.read().decode().splitlines() if x.strip()]
    finally:
        client.close()


def _remote_dir_has(prefix: str) -> bool:
    return any(name.startswith(prefix) for name in _remote_list("/var/backups/hostpanel"))


def _ids(body: str, prefix: str):
    text = body.decode(errors="replace")
    return [int(m) for m in re.findall(rf"/{prefix}/(\d+)/delete", text)]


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
    dbname = f"bkdb{ts}"
    domain = f"bkdom{ts}.test"

    # Prereq resources.
    _post(op, "/mysql/create", {"name": dbname, "password": "DbPass123!"})
    _post(op, "/domains/create", {"domain": domain, "php_version": "8.1"})

    # 1) Backup page renders.
    status, body = _get(op, "/backup")
    results.append(("GET /backup -> 200", status == 200 and b"Backup" in body))

    # 2) Create database backup.
    status, body = _post(op, "/backup/create", {"kind": "database", "target": dbname})
    results.append(("db backup created", "backup ساخته شد" in body.decode(errors="replace")))

    # 3) Create webroot backup.
    status, body = _post(op, "/backup/create", {"kind": "webroot", "target": domain})
    results.append(("webroot backup created", "backup ساخته شد" in body.decode(errors="replace")))

    # 4) Both appear in list with sizes > 0.
    status, body = _get(op, "/backup")
    text = body.decode(errors="replace")
    results.append(("db backup listed", dbname in text))
    results.append(("webroot backup listed", domain in text))
    results.append(("size nonzero", not re.search(r"<td class=\"muted\">0 بایت</td>", text)))

    # 5) Download db backup.
    ids = _ids(body, "backup")
    results.append(("backup ids found", len(ids) >= 2))
    if ids:
        status, data = _get(op, f"/backup/{ids[0]}/download")
        results.append(("download db backup", status == 200 and len(data) > 0))
    if MODE == "ssh":
        results.append(("backup files on host", _remote_dir_has(dbname)))

    # 6) Invalid kind rejected.
    status, body = _post(op, "/backup/create", {"kind": "bogus", "target": dbname})
    results.append(("invalid kind rejected", "نامعتبر" in body.decode(errors="replace")))

    # 7) Delete backups; files gone.
    deleted = 0
    for bid in ids:
        status, body = _post(op, f"/backup/{bid}/delete", {})
        if "حذف شد" in body.decode(errors="replace"):
            deleted += 1
    results.append(("backups deleted", deleted == len(ids) and len(ids) >= 2))
    status, body = _get(op, "/backup")
    text = body.decode(errors="replace")
    results.append(("list empty after delete", "هنوز backup ساخته نشده است" in text))
    if MODE == "ssh":
        time.sleep(1)
        results.append(("host files removed",
                        not _remote_dir_has(dbname) and not _remote_dir_has(domain)))

    # Cleanup prereq resources (find the id of the row for THIS run's names;
    # the name cell precedes the delete form in the table rows).
    status, body = _get(op, "/mysql")
    m = re.search(rf'<td><strong[^>]*>{dbname}</strong>.*?/mysql/(\d+)/delete',
                  body.decode(errors="replace"), re.S)
    if m:
        _post(op, f"/mysql/{m.group(1)}/delete", {})
    status, body = _get(op, "/domains")
    m = re.search(rf'<td><strong[^>]*>{re.escape(domain)}</strong>.*?/domains/(\d+)/delete',
                  body.decode(errors="replace"), re.S)
    if m:
        _post(op, f"/domains/{m.group(1)}/delete", {})

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())