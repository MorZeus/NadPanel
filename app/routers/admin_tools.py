"""Admin Server Tools: System Info, Process Monitor, System File Editor, All-User Cron, Settings, Move User."""
from __future__ import annotations

import time
from urllib.parse import quote

from fastapi import APIRouter, Request, Form
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import auth, database, deps
from ..sysops import get_sysops

router = APIRouter(prefix="/admin/tools", tags=["admin-tools"])
from ..templating import templates

CONFIG_KEYS = ("nginx.conf", "php.ini", "exim4.conf")


def _get_settings() -> dict[str, str]:
    with database.connect() as conn:
        rows = conn.execute("SELECT key, value FROM panel_settings").fetchall()
    return {r["key"]: r["value"] for r in rows}


@router.get("")
def tools_page(request: Request, cfg_key: str = "nginx.conf", msg: str = "", kind: str = "ok"):
    principal = deps.require_admin(request)
    sysops = get_sysops()
    sys_info = sysops.system_info()
    procs = sysops.list_processes()
    if cfg_key not in CONFIG_KEYS:
        cfg_key = "nginx.conf"
    try:
        cfg_content = sysops.read_config_file(cfg_key)
    except Exception as exc:
        cfg_content = f"# Error reading {cfg_key}: {exc}"

    with database.connect() as conn:
        all_crons = [dict(r) for r in conn.execute(
            "SELECT c.*, u.username FROM cron_jobs c JOIN users u ON u.id = c.user_id ORDER BY c.id DESC"
        ).fetchall()]
        resellers = [dict(r) for r in conn.execute(
            "SELECT id, username FROM users WHERE role IN ('admin','reseller') ORDER BY username"
        ).fetchall()]
        users = [dict(r) for r in conn.execute(
            "SELECT id, username, role, parent_id FROM users WHERE role = 'user' ORDER BY username"
        ).fetchall()]

    settings = _get_settings()
    return templates.TemplateResponse(
        request,
        "admin_tools.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "tools",
            "sys_info": sys_info,
            "procs": procs,
            "cfg_key": cfg_key,
            "cfg_keys": CONFIG_KEYS,
            "cfg_content": cfg_content,
            "all_crons": all_crons,
            "resellers": resellers,
            "users": users,
            "settings": settings,
            "msg": msg,
            "kind": kind,
        },
    )


@router.post("/process/{pid}/kill")
def kill_proc(request: Request, pid: int):
    principal = deps.require_admin(request)
    try:
        get_sysops().kill_process(pid)
        auth.audit(principal.id, principal.username, "process.kill", f"pid={pid}", request.client.host if request.client else "")
        return RedirectResponse("/admin/tools?msg=" + quote(f"پروسه {pid} متوقف شد") + "&kind=ok", status_code=303)
    except Exception as exc:
        return RedirectResponse("/admin/tools?msg=" + quote(str(exc)) + "&kind=error", status_code=303)


@router.post("/config/save")
def save_config(request: Request, cfg_key: str = Form(...), content: str = Form(...)):
    principal = deps.require_admin(request)
    try:
        get_sysops().write_config_file(cfg_key, content)
        auth.audit(principal.id, principal.username, "config.edit", cfg_key, request.client.host if request.client else "")
        return RedirectResponse(f"/admin/tools?cfg_key={quote(cfg_key)}&msg=" + quote(f"فایل {cfg_key} ذخیره شد") + "&kind=ok", status_code=303)
    except Exception as exc:
        return RedirectResponse(f"/admin/tools?cfg_key={quote(cfg_key)}&msg=" + quote(str(exc)) + "&kind=error", status_code=303)


@router.post("/move-user")
def move_user(request: Request, user_id: int = Form(...), reseller_id: int = Form(0)):
    principal = deps.require_admin(request)
    parent_val = reseller_id if reseller_id > 0 else None
    with database.connect() as conn:
        conn.execute("UPDATE users SET parent_id = ? WHERE id = ? AND role = 'user'", (parent_val, user_id))
        conn.commit()
    auth.audit(principal.id, principal.username, "user.move_reseller", f"user={user_id} parent={parent_val}", request.client.host if request.client else "")
    return RedirectResponse("/admin/tools?msg=" + quote("کاربر به ریسلر جدید منتقل شد") + "&kind=ok", status_code=303)


@router.post("/settings/save")
def save_settings(
    request: Request,
    panel_title: str = Form("HostPanel"),
    admin_email: str = Form(""),
    enforce_2fa_admins: str = Form("0"),
):
    principal = deps.require_admin(request)
    now = time.time()
    pairs = {
        "panel_title": panel_title.strip()[:64] or "HostPanel",
        "admin_email": admin_email.strip()[:120],
        "enforce_2fa_admins": "1" if enforce_2fa_admins == "1" else "0",
    }
    with database.connect() as conn:
        for k, v in pairs.items():
            conn.execute(
                "INSERT INTO panel_settings (key, value, updated_at) VALUES (?, ?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (k, v, now),
            )
        conn.commit()
    auth.audit(principal.id, principal.username, "settings.save", "", request.client.host if request.client else "")
    return RedirectResponse("/admin/tools?msg=" + quote("تنظیمات سراسری ذخیره شد") + "&kind=ok", status_code=303)


@router.post("/system-backup")
def run_sys_backup(request: Request):
    principal = deps.require_admin(request)
    try:
        res = get_sysops().run_system_backup()
        auth.audit(principal.id, principal.username, "system.backup", res["path"], "")
        return RedirectResponse("/admin/tools?msg=" + quote(f"بکاپ سیستمی ساخته شد ({res['size']} بایت)") + "&kind=ok", status_code=303)
    except Exception as exc:
        return RedirectResponse("/admin/tools?msg=" + quote(str(exc)) + "&kind=error", status_code=303)


@router.post("/console")
def run_console(request: Request, command: str = Form(...)):
    principal = deps.require_admin(request)
    try:
        out = get_sysops().run_admin_console(command)
        auth.audit(principal.id, principal.username, "admin.console", command.strip()[:120], "")
        return RedirectResponse("/admin/tools?msg=" + quote(out[:300] or "اجرا شد") + "&kind=ok", status_code=303)
    except Exception as exc:
        return RedirectResponse("/admin/tools?msg=" + quote(str(exc)) + "&kind=error", status_code=303)
