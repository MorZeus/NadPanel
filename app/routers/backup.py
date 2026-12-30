"""Backup management routes (per-user): database and webroot backups."""
from __future__ import annotations

from fastapi import APIRouter, Request, Form, HTTPException
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from .. import auth, deps
from ..services import backup as backup_service
from ..services import mysql as mysql_service
from ..services import domains as domain_service
from ..services import scheduler as sched_service
from ..services.backup import BackupServiceError
from ..services.scheduler import ScheduleError
from ..sysops import get_sysops

router = APIRouter(prefix="/backup", tags=["backup"])
from ..templating import templates


def _back(msg: str = "", kind: str = "ok") -> RedirectResponse:
    return RedirectResponse(f"/backup?msg={msg}&kind={kind}", status_code=303)


@router.get("")
def backup_page(request: Request):
    principal = deps.require_login(request)
    rows = backup_service.list_backups(user_id=principal.id)
    schedules = sched_service.list_schedules(user_id=principal.id)
    databases = mysql_service.list_databases(user_id=principal.id)
    domains = domain_service.list_domains(user_id=principal.id)
    msg = request.query_params.get("msg", "")
    kind = request.query_params.get("kind", "ok")
    return templates.TemplateResponse(
        request,
        "backup.html",
        {"app_name": "NadPanel", "principal": principal, "active": "backup",
         "backups": rows, "schedules": schedules,
         "databases": databases, "domains": domains,
         "msg": msg, "kind": kind},
    )


@router.post("/create")
def create(request: Request, kind: str = Form(...), target: str = Form(...)):
    principal = deps.require_login(request)
    try:
        backup_service.create_backup(principal.id, kind, target, actor=principal)
    except BackupServiceError as exc:
        return _back(str(exc), kind="error")
    except Exception as exc:  # driver errors (SshError etc.)
        return _back(f"خطا در ساخت backup: {exc}", kind="error")
    return _back("backup ساخته شد.")


@router.post("/full")
def create_full(request: Request):
    principal = deps.require_login(request)
    try:
        backup_service.create_full_account_backup(principal.id, actor=principal)
    except Exception as exc:
        return _back(f"Full backup error: {exc}", kind="error")
    return _back("Full account backup (.tar.gz) created.")


@router.get("/{backup_id}/download")
def download(request: Request, backup_id: int):
    principal = deps.require_login(request)
    row = backup_service.get_backup(backup_id)
    if row is None or row.user_id != principal.id:
        raise HTTPException(status_code=404, detail="Not found")
    data = backup_service.read_backup(backup_id)
    filename = f"{row.kind}_{row.target}_{int(row.created_at)}"
    if row.kind == "database":
        filename += ".sql.gz"
    elif row.kind == "full":
        filename += ".tar.gz"
    else:
        filename += ".webroot.tar.gz"
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/schedules/create")
def create_schedule(request: Request, kind: str = Form(...), target: str = Form(...),
                    interval_min: int = Form(...)):
    principal = deps.require_login(request)
    try:
        sched_service.create_schedule(principal.id, kind, target, interval_min, actor=principal)
    except ScheduleError as exc:
        return _back(str(exc), kind="error")
    return _back("زمان‌بندی backup اضافه شد.")


@router.post("/schedules/{schedule_id}/toggle")
def toggle_schedule(request: Request, schedule_id: int, enabled: str = Form(...)):
    principal = deps.require_login(request)
    _check_schedule_owner(principal, schedule_id)
    try:
        sched_service.toggle_schedule(schedule_id, enabled == "1", actor=principal)
    except ScheduleError as exc:
        return _back(str(exc), kind="error")
    return _back("وضعیت زمان‌بندی تغییر کرد.")


@router.post("/schedules/{schedule_id}/delete")
def delete_schedule(request: Request, schedule_id: int):
    principal = deps.require_login(request)
    _check_schedule_owner(principal, schedule_id)
    sched_service.delete_schedule(schedule_id, actor=principal)
    return _back("زمان‌بندی حذف شد.")


def _check_schedule_owner(principal, schedule_id: int) -> None:
    row = sched_service.get_schedule(schedule_id)
    if row is None or row.user_id != principal.id:
        raise HTTPException(status_code=404, detail="Not found")


@router.post("/{backup_id}/restore")
def restore(request: Request, backup_id: int):
    principal = deps.require_login(request)
    row = backup_service.get_backup(backup_id)
    if row is None or row.user_id != principal.id:
        raise HTTPException(status_code=404, detail="Not found")
    try:
        if row.kind == "full":
            backup_service.restore_full_account_backup(backup_id, actor=principal)
        else:
            get_sysops().restore_backup(row.kind, row.target, row.path)
            auth.audit(principal.id, principal.username, "backup.restore", f"{row.kind}:{row.target}", "")
    except Exception as exc:
        return _back(f"خطا در بازگردانی: {exc}", kind="error")
    return _back(f"بکاپ {row.target} با موفقیت بازگردانی شد.")


@router.post("/{backup_id}/delete")
def delete(request: Request, backup_id: int):
    principal = deps.require_login(request)
    row = backup_service.get_backup(backup_id)
    if row is None or row.user_id != principal.id:
        raise HTTPException(status_code=404, detail="Not found")
    try:
        backup_service.remove_backup(backup_id, actor=principal)
    except BackupServiceError as exc:
        return _back(str(exc), kind="error")
    except Exception as exc:
        return _back(f"خطا در حذف backup: {exc}", kind="error")
    return _back("backup حذف شد.")