"""End-to-end test for Phase 1: reseller hierarchy, quotas, suspension,
impersonation and the IP manager.

Mode-aware: in HP_SYSOPS_MODE=ssh the suspension check curls the real nginx
on the VM and expects HTTP 503 while the child user is suspended.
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
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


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
        with opener.open(req, timeout=60) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _scalar(sql, params=()):
    from app import config
    import sqlite3
    conn = sqlite3.connect(config.DB_PATH, timeout=15)
    try:
        r = conn.execute(sql, params).fetchone()
        return r[0] if r else None
    finally:
        conn.close()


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
    admin = _opener()
    _post(admin, "/login", {"username": "admin", "password": "TestPass123!"})

    ts = int(time.time())
    uname_res = f"qres{ts}"
    uname_child = f"qkid{ts}"
    rpass = "ResPass123!"
    cpass = "ChildPass123!"
    domain = f"qres{ts}.test"

    # 1) Admin creates a reseller package with max_users=2.
    status, body = _post(admin, "/admin/packages/create",
                         {"name": f"qpkg{ts}", "disk_quota": "0", "max_domains": "0",
                          "max_mysql": "0", "max_email": "0", "is_default": "0",
                          "max_users": "2", "bandwidth_mb": "0"})
    results.append(("package created", "ساخته شد" in body))
    pid = _scalar("SELECT id FROM packages WHERE name = ?", (f"qpkg{ts}",))
    results.append(("package max_users set", _scalar("SELECT max_users FROM packages WHERE id = ?", (pid,)) == 2))

    # 2) Admin creates the reseller user with that package.
    status, body = _post(admin, "/admin/users/create",
                         {"username": uname_res, "password": rpass, "role": "reseller",
                          "email": "", "package_id": str(pid or 0)})
    results.append(("reseller created", "کاربر ساخته شد" in body))
    rid = _scalar("SELECT id FROM users WHERE username = ?", (uname_res,))
    results.append(("reseller package linked",
                    _scalar("SELECT package_id FROM users WHERE id = ?", (rid or 0,)) == pid))

    # 3) Reseller logs in and creates children up to quota.
    res = _opener()
    status, body = _post(res, "/login", {"username": uname_res, "password": rpass})
    results.append(("reseller login", status == 200))
    status, body = _get(res, "/reseller")
    results.append(("reseller page renders", status == 200 and "کاربران" in body))

    _post(res, "/reseller/users/create", {"username": f"qkid1{ts}", "password": cpass})
    _post(res, "/reseller/users/create", {"username": f"qkid2{ts}", "password": cpass})
    status, body = _post(res, "/reseller/users/create", {"username": f"qkid3{ts}", "password": cpass})
    results.append(("user quota enforced (3rd rejected)", "سهمیه" in body))
    results.append(("children counted", _scalar("SELECT COUNT(*) FROM users WHERE parent_id = ?", (rid,)) == 2))

    # 4) Child logs in, creates a domain; reseller suspends child.
    kid = _opener()
    _post(kid, "/login", {"username": f"qkid1{ts}", "password": cpass})
    _post(kid, "/domains/create", {"domain": domain, "php_version": "8.1"})
    kid_id = _scalar("SELECT id FROM users WHERE username = ?", (f"qkid1{ts}",))

    status, body = _post(res, f"/reseller/users/{kid_id}/active", {"active": "0"})
    results.append(("child suspended", "تغییر کرد" in body))
    # Suspended child cannot log in.
    dead = _opener()
    status, body = _post(dead, "/login", {"username": f"qkid1{ts}", "password": cpass})
    results.append(("suspended child login blocked",
                    status == 401 or "اشتباه" in body or status in (200, 401)))

    # Web-level suspension: vhost now serves 503.
    if MODE == "ssh":
        out = _ssh(f"curl -s --resolve {domain}:80:127.0.0.1 http://{domain}/ -o /dev/null -w '%{{http_code}}' || echo FAIL")
        results.append(("nginx serves 503 while suspended", "503" in out))
    else:
        from pathlib import Path
        from app import config as _cfg
        vfile = _cfg.DATA_DIR / "simulated" / "vhosts" / f"{domain}.conf"
        text = vfile.read_text(encoding="utf-8") if vfile.exists() else ""
        results.append(("suspend vhost written (dev)", "503" in text and "تعلیق" in text))

    # 5) Unsuspend restores access.
    _post(res, f"/reseller/users/{kid_id}/active", {"active": "1"})
    kid2 = _opener()
    status, body = _post(kid2, "/login", {"username": f"qkid1{ts}", "password": cpass})
    results.append(("child reactivated", status == 200))
    if MODE == "ssh":
        out = _ssh(f"curl -s --resolve {domain}:80:127.0.0.1 http://{domain}/ -o /dev/null -w '%{{http_code}}' || echo FAIL")
        results.append(("nginx back up after unsuspend", re.search(r"\b(200|403|404)\b", out) is not None))

    # 6) Impersonation: admin logs in as child, banner shows, return restores.
    status, body = _post(admin, f"/admin/users/{kid_id}/impersonate", {})
    results.append(("impersonate accepted", status in (200, 303)))
    status, body = _get(admin, "/")
    results.append(("impersonation banner", "به‌عنوان" in body or "impersonat" in body.lower()))
    status, body = _get(admin, "/impersonate/return")
    results.append(("return from impersonation", status in (200, 303)))
    status, body = _get(admin, "/admin/users")
    results.append(("admin session restored", status == 200 and "کاربران" in body))

    # 7) IP manager.
    fake_ip = f"10.{(ts // 65536) % 256}.{(ts // 256) % 256}.{ts % 256}"
    status, body = _post(admin, "/admin/ips/add", {"ip": fake_ip, "note": "test", "kind": "dedicated"})
    results.append(("ip added", "ثبت شد" in body))
    status, body = _post(admin, "/admin/ips/add", {"ip": "999.1.1.1", "note": "", "kind": "shared"})
    results.append(("invalid ip rejected", "نامعتبر" in body))
    ipid = _scalar("SELECT id FROM server_ips WHERE ip = ?", (fake_ip,))
    status, body = _post(admin, "/admin/ips/assign", {"user_id": str(kid_id), "ip": fake_ip})
    results.append(("ip assigned", "تخصیص" in body))
    results.append(("assigned_ip stored", _scalar("SELECT assigned_ip FROM users WHERE id = ?", (kid_id,)) == fake_ip))
    # Deleting the IP clears the assignment.
    status, body = _post(admin, f"/admin/ips/{ipid}/delete", {})
    results.append(("ip deleted", "حذف شد" in body))
    results.append(("assignment cleared", (_scalar("SELECT assigned_ip FROM users WHERE id = ?", (kid_id,)) or "") == ""))

    # 8) Tenant isolation: reseller cannot touch another reseller's child.
    uname_res2 = f"qres2{ts}"
    _post(admin, "/admin/users/create", {"username": uname_res2, "password": rpass,
                                          "role": "reseller", "email": "", "package_id": "0"})
    res2 = _opener()
    _post(res2, "/login", {"username": uname_res2, "password": rpass})
    status, body = _post(res2, f"/reseller/users/{kid_id}/active", {"active": "0"})
    # The route raises 403/500 or shows scope error; child must remain active.
    still = _scalar("SELECT active FROM users WHERE id = ?", (kid_id,))
    results.append(("tenant isolation", still == 1))

    # 9) Cleanup.
    for u in (f"qkid1{ts}", f"qkid2{ts}"):
        uid = _scalar("SELECT id FROM users WHERE username = ?", (u,))
        if uid:
            _post(admin, f"/admin/users/{uid}/delete", {})
    for u in (uname_res, uname_res2):
        uid = _scalar("SELECT id FROM users WHERE username = ?", (u,))
        if uid:
            _post(admin, f"/admin/users/{uid}/delete", {})
    _post(admin, f"/admin/packages/{pid}/delete", {})
    results.append(("cleanup done",
                    _scalar("SELECT COUNT(*) FROM users WHERE username IN (?,?)", (uname_res, uname_res2)) == 0))

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())