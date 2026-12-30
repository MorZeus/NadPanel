"""FTP account management routes (per-user, pure-ftpd via PAM)."""
from __future__ import annotations

from fastapi import APIRouter, Request, Form, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import deps
from ..services import ftp as ftp_service
from ..services.ftp import FtpServiceError

router = APIRouter(prefix="/ftp", tags=["ftp"])
from ..templating import templates


def _back(msg: str = "", kind: str = "ok") -> RedirectResponse:
    return RedirectResponse(f"/ftp?msg={msg}&kind={kind}", status_code=303)


@router.get("")
def ftp_page(request: Request):
    principal = deps.require_login(request)
    rows = ftp_service.list_ftp_accounts(user_id=principal.id)
    msg = request.query_params.get("msg", "")
    kind = request.query_params.get("kind", "ok")
    return templates.TemplateResponse(
        request,
        "ftp.html",
        {"app_name": "NadPanel", "principal": principal, "active": "ftp",
         "accounts": rows, "msg": msg, "kind": kind},
    )


@router.post("/create")
def create_account(request: Request, username: str = Form(...), password: str = Form("")):
    principal = deps.require_login(request)
    try:
        ftp_service.create_ftp_account(principal.id, username, password=password, actor=principal)
    except FtpServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("حساب FTP ساخته شد.")


@router.post("/{ftp_id}/password")
def change_password(request: Request, ftp_id: int, password: str = Form(...)):
    principal = deps.require_login(request)
    _check_owner(principal, ftp_id)
    try:
        ftp_service.set_ftp_password(ftp_id, password, actor=principal)
    except FtpServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("رمز FTP تغییر کرد.")


@router.post("/{ftp_id}/delete")
def delete_account(request: Request, ftp_id: int):
    principal = deps.require_login(request)
    _check_owner(principal, ftp_id)
    try:
        ftp_service.remove_ftp_account(ftp_id, actor=principal)
    except FtpServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("حساب FTP حذف شد.")


def _check_owner(principal, ftp_id: int) -> None:
    rows = ftp_service.list_ftp_accounts(user_id=principal.id)
    if not any(r.id == ftp_id for r in rows) and not principal.is_admin:
        raise HTTPException(status_code=404, detail="Not found")