"""Admin Backup/Transfer (/admin/backup) — DirectAdmin CMD_ADMIN_BACKUP equivalent."""
from __future__ import annotations

import time
from urllib.parse import quote

from fastapi import APIRouter, Request, Form
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import auth, database, deps
from ..services import backup as backup_service
from ..services import domains as domain_service
from ..services import mysql as mysql_service
from ..services import users as user_service

router = APIRouter(prefix="/admin/backup", tags=["admin-backup"])
from ..templating import templates


@router.get("")
def admin_backup_page(request: Request, msg: str = "", kind: str = "ok"):
    principal = deps.require_admin(request)
    users = user_service.list_users()
    with database.connect() as conn:
        backups = [dict(r) for r in conn.execute(
            "SELECT b.*, u.username FROM backups b JOIN users u ON u.id = b.user_id ORDER BY b.id DESC LIMIT 50"
        ).fetchall()]
        crons = [dict(r) for r in conn.execute(
            "SELECT s.*, u.username FROM backup_schedules s JOIN users u ON u.id = s.user_id ORDER BY s.id DESC"
        ).fetchall()]
        ips = [dict(r) for r in conn.execute("SELECT ip FROM server_ips ORDER BY ip").fetchall()] if _table_exists(conn, "server_ips") else []
        settings = {
            r["key"]: r["value"]
            for r in conn.execute("SELECT key, value FROM panel_settings WHERE key LIKE 'admin_bk_%'").fetchall()
        }
    return templates.TemplateResponse(
        request,
        "admin_backup.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "admin_backup",
            "users": users,
            "backups": backups,
            "crons": crons,
            "ips": ips,
            "settings": settings,
            "msg": msg,
            "kind": kind,
        },
    )


def _table_exists(conn, name: str) -> bool:
    row = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
    return row is not None


@router.post("/run")
async def run_admin_backup(request: Request):
    principal = deps.require_admin(request)
    form = await request.form()
    who = str(form.get("who", "all"))
    selected_ids = {int(x) for x in form.getlist("selected_users") if str(x).isdigit()}
    skip_suspended = form.get("skip_suspended") == "1"

    users = user_service.list_users()
    targets = []
    for u in users:
        if skip_suspended and not u.active:
            continue
        if who == "selected" and u.id not in selected_ids:
            continue
        if who == "except" and u.id in selected_ids:
            continue
        targets.append(u)

    created = 0
    for u in targets:
        for dom in domain_service.list_domains(user_id=u.id):
            try:
                backup_service.create_backup(u.id, "webroot", dom.domain, actor=principal)
                created += 1
            except Exception:
                pass
        for db in mysql_service.list_databases(user_id=u.id):
            try:
                backup_service.create_backup(u.id, "database", db.name, actor=principal)
                created += 1
            except Exception:
                pass

    auth.audit(principal.id, principal.username, "admin.backup.run", f"users={len(targets)} items={created}", "")
    return RedirectResponse("/admin/backup?msg=" + quote(f"Admin backup completed: {created} archive(s) created") + "&kind=ok", status_code=303)


@router.post("/settings")
def save_admin_backup_settings(
    request: Request,
    notify_msg: str = Form("0"),
    local_ns: str = Form("0"),
    restore_spf: str = Form("0"),
):
    principal = deps.require_admin(request)
    now = time.time()
    pairs = {
        "admin_bk_notify": "1" if notify_msg == "1" else "0",
        "admin_bk_local_ns": "1" if local_ns == "1" else "0",
        "admin_bk_restore_spf": "1" if restore_spf == "1" else "0",
    }
    with database.connect() as conn:
        for k, v in pairs.items():
            conn.execute(
                "INSERT INTO panel_settings (key, value, updated_at) VALUES (?, ?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (k, v, now),
            )
        conn.commit()
    return RedirectResponse("/admin/backup?msg=" + quote("Backup/Restore settings saved") + "&kind=ok", status_code=303)
