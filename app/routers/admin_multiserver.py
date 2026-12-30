"""Admin Multi-Server Setup & Complete Usage Statistics."""
from __future__ import annotations

import ipaddress
import time
from urllib.parse import quote

from fastapi import APIRouter, Request, Form
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import auth, database, deps
from ..sysops import get_sysops

router = APIRouter(prefix="/admin/multi-server", tags=["admin-multi-server"])
from ..templating import templates


@router.get("")
def multiserver_page(request: Request, msg: str = "", kind: str = "ok"):
    principal = deps.require_admin(request)
    sys_info = get_sysops().system_info()
    with database.connect() as conn:
        servers = [dict(r) for r in conn.execute("SELECT * FROM multi_servers ORDER BY id DESC").fetchall()]
        totals = {
            "users": conn.execute("SELECT COUNT(*) FROM users WHERE role='user'").fetchone()[0],
            "resellers": conn.execute("SELECT COUNT(*) FROM users WHERE role='reseller'").fetchone()[0],
            "admins": conn.execute("SELECT COUNT(*) FROM users WHERE role='admin'").fetchone()[0],
            "domains": conn.execute("SELECT COUNT(*) FROM domains").fetchone()[0],
            "mysql": conn.execute("SELECT COUNT(*) FROM mysql_databases").fetchone()[0],
            "emails": conn.execute("SELECT COUNT(*) FROM email_accounts").fetchone()[0],
            "forwarders": conn.execute("SELECT COUNT(*) FROM email_forwarders").fetchone()[0],
            "ftp": conn.execute("SELECT COUNT(*) FROM ftp_accounts").fetchone()[0],
            "backups": conn.execute("SELECT COUNT(*) FROM backups").fetchone()[0],
            "apps": conn.execute("SELECT COUNT(*) FROM managed_apps").fetchone()[0],
        }
    return templates.TemplateResponse(
        request,
        "admin_multiserver.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "multiserver",
            "servers": servers,
            "totals": totals,
            "sys_info": sys_info,
            "msg": msg,
            "kind": kind,
        },
    )


@router.post("/add")
def add_server(
    request: Request,
    ip: str = Form(...),
    port: int = Form(8000),
    username: str = Form("admin"),
    use_ssl: str = Form("1"),
):
    principal = deps.require_admin(request)
    try:
        ipaddress.ip_address(ip.strip())
    except ValueError:
        return RedirectResponse("/admin/multi-server?msg=" + quote("آدرس IP نامعتبر است") + "&kind=error", status_code=303)
    try:
        with database.connect() as conn:
            conn.execute(
                "INSERT INTO multi_servers (ip, port, username, use_ssl, status, created_at) VALUES (?, ?, ?, ?, 'active', ?)",
                (ip.strip(), max(1, min(int(port), 65535)), username.strip()[:64] or "admin", 1 if use_ssl == "1" else 0, time.time()),
            )
            conn.commit()
    except Exception:
        return RedirectResponse("/admin/multi-server?msg=" + quote("این سرور قبلاً ثبت شده است") + "&kind=error", status_code=303)
    auth.audit(principal.id, principal.username, "multiserver.add", ip.strip(), "")
    return RedirectResponse("/admin/multi-server?msg=" + quote("سرور کلاستر اضافه شد") + "&kind=ok", status_code=303)


@router.post("/{sid}/delete")
def delete_server(request: Request, sid: int):
    principal = deps.require_admin(request)
    with database.connect() as conn:
        conn.execute("DELETE FROM multi_servers WHERE id = ?", (sid,))
        conn.commit()
    auth.audit(principal.id, principal.username, "multiserver.delete", f"id={sid}", "")
    return RedirectResponse("/admin/multi-server?msg=" + quote("سرور حذف شد") + "&kind=ok", status_code=303)
