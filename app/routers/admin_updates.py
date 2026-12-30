"""Admin Updates & Patch Management routes."""
from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import auth, deps
from ..services import updater
from ..sysops import get_sysops

router = APIRouter(prefix="/admin/updates", tags=["admin-updates"])
from ..templating import templates


@router.get("")
def updates_page(request: Request, msg: str = "", kind: str = "ok"):
    principal = deps.require_admin(request)
    os_upd = get_sysops().system_updates_status()
    p_status = updater.panel_status()
    snapshots = updater.list_snapshots()
    return templates.TemplateResponse(
        request,
        "admin_updates.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "updates",
            "os_upd": os_upd,
            "p_status": p_status,
            "snapshots": snapshots,
            "msg": msg,
            "kind": kind,
        },
    )


@router.post("/os/enable-auto")
def enable_auto_updates(request: Request):
    principal = deps.require_admin(request)
    try:
        get_sysops().enable_unattended_upgrades()
        auth.audit(principal.id, principal.username, "updates.auto_enable", "", request.client.host if request.client else "")
        return RedirectResponse("/admin/updates?msg=" + quote("آپدیت امنیتی خودکار سرور فعال شد") + "&kind=ok", status_code=303)
    except Exception as exc:
        return RedirectResponse("/admin/updates?msg=" + quote(str(exc)) + "&kind=error", status_code=303)


@router.post("/os/apply-security")
def apply_security_updates(request: Request):
    principal = deps.require_admin(request)
    try:
        res = get_sysops().apply_system_updates(security_only=True)
        auth.audit(principal.id, principal.username, "updates.os_security", f"count={res['count']}", request.client.host if request.client else "")
        return RedirectResponse("/admin/updates?msg=" + quote(f"{res['count']} بسته امنیتی بروزرسانی شد") + "&kind=ok", status_code=303)
    except Exception as exc:
        return RedirectResponse("/admin/updates?msg=" + quote(str(exc)) + "&kind=error", status_code=303)


@router.post("/os/apply-all")
def apply_all_updates(request: Request):
    principal = deps.require_admin(request)
    try:
        res = get_sysops().apply_system_updates(security_only=False)
        auth.audit(principal.id, principal.username, "updates.os_all", f"count={res['count']}", request.client.host if request.client else "")
        return RedirectResponse("/admin/updates?msg=" + quote(f"{res['count']} بسته سیستمی بروزرسانی شد") + "&kind=ok", status_code=303)
    except Exception as exc:
        return RedirectResponse("/admin/updates?msg=" + quote(str(exc)) + "&kind=error", status_code=303)


@router.post("/panel/snapshot")
def create_panel_snapshot(request: Request):
    principal = deps.require_admin(request)
    snap = updater.create_snapshot(label=f"manual-{principal.username}")
    auth.audit(principal.id, principal.username, "panel.snapshot", snap["name"], request.client.host if request.client else "")
    return RedirectResponse("/admin/updates?msg=" + quote(f"اسنپ‌شات {snap['name']} ساخته شد") + "&kind=ok", status_code=303)


@router.post("/panel/self-update")
def self_update_panel(request: Request):
    principal = deps.require_admin(request)
    res = updater.run_safe_self_update()
    auth.audit(principal.id, principal.username, "panel.self_update", f"ok={res['ok']} snap={res['snapshot']}", request.client.host if request.client else "")
    kind = "ok" if res["ok"] else "error"
    return RedirectResponse("/admin/updates?msg=" + quote(res["message"]) + f"&kind={kind}", status_code=303)


@router.post("/panel/rollback/{name}")
def rollback_panel(request: Request, name: str):
    principal = deps.require_admin(request)
    try:
        updater.restore_snapshot(name)
        auth.audit(principal.id, principal.username, "panel.rollback", name, request.client.host if request.client else "")
        return RedirectResponse("/admin/updates?msg=" + quote(f"بازگشت به {name} با موفقیت انجام شد") + "&kind=ok", status_code=303)
    except Exception as exc:
        return RedirectResponse("/admin/updates?msg=" + quote(str(exc)) + "&kind=error", status_code=303)
