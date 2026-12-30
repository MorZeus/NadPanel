"""Reseller-scoped user management + impersonation routes.

Resellers manage only their own children (users.parent_id). Admins additionally
get impersonation of any user via /admin/users routes (wired in main.py helpers
below). Impersonation sessions carry a banner + quick-return.
"""
from __future__ import annotations

from fastapi import APIRouter, Request, Form, HTTPException
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from .. import auth, deps
from ..services import resellers as reseller_service
from ..services.resellers import ResellerServiceError

router = APIRouter(tags=["reseller"])
from ..templating import templates


def _require_reseller(request: Request) -> auth.Principal:
    principal = deps.require_login(request)
    if not principal.is_reseller and not principal.is_admin:
        raise HTTPException(status_code=403, detail="Reseller only")
    return principal


def _back(msg: str = "", kind: str = "ok") -> RedirectResponse:
    return RedirectResponse(f"/reseller?msg={msg}&kind={kind}", status_code=303)


@router.get("/reseller")
def reseller_page(request: Request):
    principal = _require_reseller(request)
    managed = reseller_service.list_managed(principal.id)
    msg = request.query_params.get("msg", "")
    kind = request.query_params.get("kind", "ok")
    return templates.TemplateResponse(
        request,
        "reseller_users.html",
        {"app_name": "NadPanel", "principal": principal, "active": "reseller",
         "managed": managed, "msg": msg, "kind": kind},
    )


@router.post("/reseller/users/create")
def create_child(request: Request, username: str = Form(...), password: str = Form(...)):
    principal = _require_reseller(request)
    if not principal.is_reseller:
        raise HTTPException(status_code=403, detail="Reseller only")
    try:
        reseller_service.create_child(principal.id, username, password, actor=principal)
    except ResellerServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("کاربر ساخته شد.")


@router.post("/reseller/users/{user_id}/active")
def toggle_child(request: Request, user_id: int, active: int = Form(...)):
    principal = _require_reseller(request)
    if not principal.is_reseller:
        raise HTTPException(status_code=403, detail="Reseller only")
    try:
        reseller_service.set_child_active(principal.id, user_id, bool(active), actor=principal)
    except ResellerServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("وضعیت کاربر تغییر کرد.")


@router.post("/reseller/users/{user_id}/password")
def child_password(request: Request, user_id: int, password: str = Form(...)):
    principal = _require_reseller(request)
    if not principal.is_reseller:
        raise HTTPException(status_code=403, detail="Reseller only")
    try:
        reseller_service.set_child_password(principal.id, user_id, password, actor=principal)
    except ResellerServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("رمز عبور تغییر کرد.")


@router.post("/reseller/users/{user_id}/delete")
def delete_child(request: Request, user_id: int):
    principal = _require_reseller(request)
    if not principal.is_reseller:
        raise HTTPException(status_code=403, detail="Reseller only")
    try:
        reseller_service.delete_child(principal.id, user_id, actor=principal)
    except ResellerServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("کاربر حذف شد.")


@router.post("/reseller/users/{user_id}/impersonate")
def impersonate_child(request: Request, user_id: int, response: Response = None):
    principal = _require_reseller(request)
    return _do_impersonate(request, response, principal, user_id)


@router.post("/admin/users/{user_id}/impersonate")
def impersonate_any(request: Request, user_id: int, response: Response = None):
    principal = deps.require_admin(request)
    return _do_impersonate(request, response, principal, user_id)


def _do_impersonate(request: Request, response: Response,
                     principal: auth.Principal, user_id: int):
    if principal.id == user_id:
        raise HTTPException(status_code=400, detail="Cannot impersonate self")
    if not reseller_service.can_impersonate(principal, user_id):
        raise HTTPException(status_code=403, detail="Not allowed")
    actor_sid = request.cookies.get(deps.SESSION_COOKIE, "")
    new_sid = auth.start_impersonation(principal, actor_sid, user_id,
                                        ip=request.client.host if request.client else "")
    if new_sid is None:
        raise HTTPException(status_code=404, detail="User not found or inactive")
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(deps.SESSION_COOKIE, new_sid, httponly=True, samesite="lax", path="/")
    return resp


@router.get("/impersonate/return")
def return_from_impersonation(request: Request):
    """Quick-return: switch the cookie back to the actor's original session."""
    principal = deps.current_principal(request)
    if principal is None or not principal.is_impersonation:
        # Not an impersonation session — do nothing (never log a normal user out).
        return RedirectResponse("/", status_code=303)
    sid = request.cookies.get(deps.SESSION_COOKIE, "")
    original = auth.end_impersonation(sid)
    resp = RedirectResponse("/", status_code=303)
    if original:
        resp.set_cookie(deps.SESSION_COOKIE, original, httponly=True, samesite="lax", path="/")
    return resp