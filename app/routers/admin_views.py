"""Admin-only read/manage views: audit log, service status, packages."""
from __future__ import annotations

from fastapi import APIRouter, Request, Form, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import auth, deps
from ..sysops import get_sysops
from ..sysops.base import ServiceStatus
from ..services import packages as pkg_service
from ..services.packages import PackageServiceError

router = APIRouter(prefix="/admin", tags=["admin-views"])
from ..templating import templates


# --- Audit log viewer ----------------------------------------------------
@router.get("/audit")
def audit_page(request: Request, action: str = "", limit: int = 200):
    deps.require_admin(request)
    rows = auth.list_audit(limit=limit, action_filter=action)
    return templates.TemplateResponse(
        request,
        "audit.html",
        {"app_name": "NadPanel", "principal": deps.require_admin(request),
         "active": "audit", "rows": rows, "action": action},
    )


# --- Service status -------------------------------------------------------
WATCHED_SERVICES = ["nginx", "mariadb", "php8.1-fpm", "php8.3-fpm", "dovecot", "exim", "pure-ftpd"]


@router.get("/services")
def services_page(request: Request):
    deps.require_admin(request)
    ops = get_sysops()
    statuses = []
    for name in WATCHED_SERVICES:
        try:
            st = ops.service_status(name)
            statuses.append(st)
        except Exception as exc:  # noqa: BLE001
            statuses.append(ServiceStatus(name=name, running=False, detail=str(exc)))
    return templates.TemplateResponse(
        request,
        "services.html",
        {"app_name": "NadPanel", "principal": deps.require_admin(request),
         "active": "services", "statuses": statuses},
    )


# --- Packages ----------------------------------------------------------------
@router.get("/packages")
def packages_page(request: Request, msg: str = "", kind: str = "ok"):
    principal = deps.require_admin(request)
    rows = pkg_service.list_packages()
    return templates.TemplateResponse(
        request,
        "packages.html",
        {"app_name": "NadPanel", "principal": principal,
         "active": "packages", "packages": rows, "msg": msg, "kind": kind},
    )


@router.get("/packages/new")
def new_package_page(request: Request):
    principal = deps.require_admin(request)
    return templates.TemplateResponse(
        request,
        "package_form.html",
        {"app_name": "NadPanel", "principal": principal,
         "active": "packages", "pkg": None, "action": "/admin/packages/create"},
    )


@router.get("/packages/{pid}/edit")
def edit_package_page(request: Request, pid: int):
    principal = deps.require_admin(request)
    pkg = pkg_service.get_package(pid)
    if pkg is None:
        return RedirectResponse("/admin/packages?msg=پکیج%20یافت%20نشد&kind=error", status_code=303)
    return templates.TemplateResponse(
        request,
        "package_form.html",
        {"app_name": "NadPanel", "principal": principal,
         "active": "packages", "pkg": pkg, "action": f"/admin/packages/{pid}/edit"},
    )


@router.post("/packages/create")
def create_package(request: Request, name: str = Form(...), disk_quota: int = Form(0),
                   max_domains: int = Form(0), max_mysql: int = Form(0), max_email: int = Form(0),
                   is_default: int = Form(0), max_users: int = Form(0), bandwidth_mb: int = Form(0)):
    principal = deps.require_admin(request)
    try:
        pkg_service.create_package(name, disk_quota=disk_quota, max_domains=max_domains,
                                   max_mysql=max_mysql, max_email=max_email,
                                   is_default=bool(is_default), max_users=max_users,
                                   bandwidth_mb=bandwidth_mb, actor=principal)
    except PackageServiceError as exc:
        return RedirectResponse(f"/admin/packages?msg={exc}&kind=error", status_code=303)
    return RedirectResponse("/admin/packages?msg=پکیج%20ساخته%20شد&kind=ok", status_code=303)


@router.post("/packages/{pid}/edit")
def update_package_submit(request: Request, pid: int, name: str = Form(...), disk_quota: int = Form(0),
                          max_domains: int = Form(0), max_mysql: int = Form(0), max_email: int = Form(0),
                          is_default: int = Form(0), max_users: int = Form(0), bandwidth_mb: int = Form(0)):
    principal = deps.require_admin(request)
    try:
        pkg_service.update_package(pid, name, disk_quota=disk_quota, max_domains=max_domains,
                                   max_mysql=max_mysql, max_email=max_email,
                                   is_default=bool(is_default), max_users=max_users,
                                   bandwidth_mb=bandwidth_mb, actor=principal)
    except PackageServiceError as exc:
        return RedirectResponse(f"/admin/packages?msg={exc}&kind=error", status_code=303)
    return RedirectResponse("/admin/packages?msg=Package%20updated.&kind=ok", status_code=303)


@router.post("/packages/{pid}/delete")
def delete_package(request: Request, pid: int):
    principal = deps.require_admin(request)
    try:
        pkg_service.remove_package(pid, actor=principal)
    except PackageServiceError as exc:
        return RedirectResponse(f"/admin/packages?msg={exc}&kind=error", status_code=303)
    return RedirectResponse("/admin/packages?msg=پکیج%20حذف%20شد&kind=ok", status_code=303)