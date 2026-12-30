"""Cron job management routes (per-user)."""
from __future__ import annotations

from fastapi import APIRouter, Request, Form, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import deps
from ..services import cron as cron_service
from ..services.cron import CronServiceError

router = APIRouter(prefix="/cron", tags=["cron"])
from ..templating import templates


def _back(msg: str = "", kind: str = "ok") -> RedirectResponse:
    return RedirectResponse(f"/cron?msg={msg}&kind={kind}", status_code=303)


@router.get("")
def cron_page(request: Request):
    principal = deps.require_login(request)
    rows = cron_service.list_crons(user_id=principal.id)
    msg = request.query_params.get("msg", "")
    kind = request.query_params.get("kind", "ok")
    return templates.TemplateResponse(
        request,
        "cron.html",
        {"app_name": "NadPanel", "principal": principal, "active": "cron",
         "jobs": rows, "msg": msg, "kind": kind},
    )


@router.post("/create")
def create_job(request: Request, schedule: str = Form(...), command: str = Form(...), name: str = Form("")):
    principal = deps.require_login(request)
    try:
        cron_service.create_cron(principal.id, schedule, command, name=name, actor=principal)
    except CronServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("cron اضافه شد.")


@router.post("/{cron_id}/toggle")
def toggle_job(request: Request, cron_id: int, enabled: int = Form(...)):
    principal = deps.require_login(request)
    _check_owner(principal, cron_id)
    try:
        cron_service.set_enabled(cron_id, bool(enabled), actor=principal)
    except CronServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("وضعیت تغییر کرد.")


@router.post("/{cron_id}/delete")
def delete_job(request: Request, cron_id: int):
    principal = deps.require_login(request)
    _check_owner(principal, cron_id)
    try:
        cron_service.remove_cron(cron_id, actor=principal)
    except CronServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("cron حذف شد.")


def _check_owner(principal, cron_id: int) -> None:
    rows = cron_service.list_crons(user_id=principal.id)
    if not any(r.id == cron_id for r in rows) and not principal.is_admin:
        raise HTTPException(status_code=404, detail="Not found")