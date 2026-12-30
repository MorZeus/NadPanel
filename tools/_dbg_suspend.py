"""Debug: reseller suspends child in ssh mode — inspect VM vhost + curl."""
import os, sys, time, urllib.parse, urllib.error, urllib.request
from http.cookiejar import CookieJar
import paramiko

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

BASE = "http://127.0.0.1:8000"

def _opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))

def _get(op, path):
    try:
        with op.open(BASE + path, timeout=30) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")

def _post(op, path, fields):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(BASE + path, data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with op.open(req, timeout=60) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")

def _ssh(script):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect("192.168.100.137", username="netadmin", timeout=15,
                   allow_agent=False, look_for_keys=True)
    try:
        _, out, err = client.exec_command("sudo -n sh", timeout=60)
        out.channel.settimeout(60)
        out.channel.sendall(script.encode() + b"\nexit\n")
        out.channel.shutdown_write()
        return out.read().decode(errors="replace") + err.read().decode(errors="replace")
    finally:
        client.close()

import sqlite3
from app import config
conn = sqlite3.connect(config.DB_PATH, timeout=15)
conn.row_factory = sqlite3.Row
def scalar(sql, params=()):
    r = conn.execute(sql, params).fetchone()
    return r[0] if r else None

ts = int(time.time())
admin = _opener()
_post(admin, "/login", {"username": "admin", "password": "TestPass123!"})

# reseller + child
_post(admin, "/admin/users/create", {"username": f"sres{ts}", "password": "SResPass123!",
                                       "role": "reseller", "email": "", "package_id": "0"})
rid = scalar("SELECT id FROM users WHERE username = ?", (f"sres{ts}",))
res = _opener()
_post(res, "/login", {"username": f"sres{ts}", "password": "SResPass123!"})
_post(res, "/reseller/users/create", {"username": f"skid{ts}", "password": "SKidPass123!"})
kid_id = scalar("SELECT id FROM users WHERE username = ?", (f"skid{ts}",))
kid = _opener()
_post(kid, "/login", {"username": f"skid{ts}", "password": "SKidPass123!"})
_post(kid, "/domains/create", {"domain": f"sdbg{ts}.test", "php_version": "8.1"})
dom = scalar("SELECT domain FROM domains WHERE user_id = ?", (kid_id,))
print("domain:", dom)

print("--- vhost file BEFORE suspend:")
print(_ssh(f"cat /etc/nginx/sites-enabled/{dom}.conf 2>&1 | head -8"))
print("--- curl BEFORE:", _ssh(f"curl -s --resolve {dom}:80:127.0.0.1 http://{dom}/ -o /dev/null -w '%{{http_code}}'"))

_post(res, f"/reseller/users/{kid_id}/active", {"active": "0"})
time.sleep(1)
print("--- vhost file AFTER suspend:")
print(_ssh(f"cat /etc/nginx/sites-enabled/{dom}.conf 2>&1 | head -8"))
print("--- curl AFTER:", _ssh(f"curl -s --resolve {dom}:80:127.0.0.1 http://{dom}/ -o /dev/null -w '%{{http_code}}'"))
print("--- nginx -t:", _ssh("nginx -t 2>&1"))
print("--- sites-enabled:", _ssh("ls /etc/nginx/sites-enabled/ | head -20"))
print("--- audit suspend events:", conn.execute("SELECT action,detail FROM audit_log ORDER BY id DESC LIMIT 5").fetchall() and
    [dict(r) for r in conn.execute("SELECT action,detail FROM audit_log ORDER BY id DESC LIMIT 5")])