"""Admin-only IP manager routes."""
from __future__ import annotations

from fastapi import APIRouter, Request, Form, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import deps
from ..services import ips as ip_service
from ..services import users as user_service
from ..services.ips import IpServiceError

router = APIRouter(prefix="/admin/ips", tags=["admin-ips"])
from ..templating import templates


def _back(msg: str = "", kind: str = "ok") -> RedirectResponse:
    return RedirectResponse(f"/admin/ips?msg={msg}&kind={kind}", status_code=303)


@router.get("")
def ips_page(request: Request):
    principal = deps.require_admin(request)
    rows = ip_service.list_ips()
    users = user_service.list_users()
    msg = request.query_params.get("msg", "")
    kind = request.query_params.get("kind", "ok")
    return templates.TemplateResponse(
        request,
        "admin_ips.html",
        {"app_name": "NadPanel", "principal": principal, "active": "ips",
         "ips": rows, "users": users, "msg": msg, "kind": kind},
    )


@router.post("/add")
def add_ip(request: Request, ip: str = Form(...), note: str = Form(""), kind: str = Form("shared")):
    deps.require_admin(request)
    try:
        ip_service.add_ip(ip, note=note, kind=kind)
    except IpServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("IP ثبت شد.")


@router.post("/{ip_id}/delete")
def delete_ip(request: Request, ip_id: int):
    deps.require_admin(request)
    try:
        ip_service.remove_ip(ip_id)
    except IpServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("IP حذف شد.")


@router.post("/assign")
def assign(request: Request, user_id: int = Form(...), ip: str = Form("")):
    deps.require_admin(request)
    try:
        ip_service.assign_ip(user_id, ip)
    except IpServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("تخصیص IP انجام شد.")