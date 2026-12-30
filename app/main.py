"""HostPanel — FastAPI application entrypoint.

A multi-tenant web hosting control panel (DirectAdmin-style). Phase 0
foundation: authentication, RBAC, session handling, and a dashboard shell.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request, Response, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import auth, config, database, i18n
from .middleware import SecurityMiddleware
from .services import scheduler
from .templating import templates
from .routers import admin_users, domains, mysql, mail, cron, dns, files, profile, admin_views, ftp, backup, resellers, admin_ips, admin_security, admin_updates, admin_tools, tickets, admin_plugins, apps, admin_logs, ssh_keys, admin_multiserver, login_keys, admin_backup, git_manager, redis_mgr, terminal

APP_DIR = Path(__file__).resolve().parent

app = FastAPI(title=config.APP_NAME, version=config.APP_VERSION, docs_url="/docs")
app.add_middleware(SecurityMiddleware)
app.include_router(admin_users.router)
app.include_router(domains.router)
app.include_router(mysql.router)
app.include_router(mail.router)
app.include_router(ftp.router)
app.include_router(backup.router)
app.include_router(cron.router)
app.include_router(dns.router)
app.include_router(files.router)
app.include_router(profile.router)
app.include_router(admin_views.router)
app.include_router(admin_security.router)
app.include_router(admin_updates.router)
app.include_router(admin_tools.router)
app.include_router(tickets.router)
app.include_router(admin_plugins.router)
app.include_router(apps.router)
app.include_router(admin_logs.router)
app.include_router(ssh_keys.router)
app.include_router(admin_multiserver.router)
app.include_router(login_keys.router)
app.include_router(admin_backup.router)
app.include_router(resellers.router)
app.include_router(admin_ips.router)
app.include_router(git_manager.router)
app.include_router(redis_mgr.router)
app.include_router(terminal.router)
app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")


@app.on_event("startup")
def _startup() -> None:
    database.init_db()
    config.TENANTS_DIR.mkdir(parents=True, exist_ok=True)
    scheduler.start()


@app.on_event("shutdown")
def _shutdown() -> None:
    scheduler.stop()


# --- Helpers ----------------------------------------------------------------
SESSION_COOKIE = "hp_session"


def _current_principal(request: Request) -> Optional[auth.Principal]:
    p = auth.get_principal_by_session(request.cookies.get(SESSION_COOKIE, ""))
    if p is not None:
        return p
    auth_hdr = request.headers.get("authorization", "")
    if auth_hdr.lower().startswith("bearer "):
        return auth.get_principal_by_api_token(auth_hdr[7:].strip())
    return None


def require_login(request: Request) -> auth.Principal:
    principal = _current_principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return principal


def require_role(principal: auth.Principal, *roles: str) -> None:
    if principal.role not in roles:
        raise HTTPException(status_code=403, detail="Forbidden")


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else ""


@app.get("/lang/{code}")
def switch_lang(request: Request, code: str):
    lang = code.lower() if code.lower() in i18n.LOCALES else "en"
    ref = request.headers.get("referer", "/")
    if not ref.startswith("/"):
        from urllib.parse import urlparse
        p = urlparse(ref)
        ref = p.path + (f"?{p.query}" if p.query else "")
        if not ref.startswith("/"):
            ref = "/"
    resp = RedirectResponse(ref, status_code=303)
    resp.set_cookie("hp_lang", lang, max_age=365 * 86400, samesite="lax", path="/")
    return resp


# --- Auth routes ----------------------------------------------------------------
@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, error: str = ""):
    if _current_principal(request):
        return RedirectResponse("/", status_code=303)
    return templates.TemplateResponse(
        request, "login.html", {"app_name": config.APP_NAME, "error": error}
    )


@app.post("/login", response_class=HTMLResponse)
def login_submit(request: Request, response: Response, username: str = Form(...), password: str = Form(...), hp_website: str = Form("")):
    ip = _client_ip(request)
    if hp_website:
        auth.audit(None, username.strip(), "login.bot_blocked", "", ip)
        return templates.TemplateResponse(
            request,
            "login.html",
            {"app_name": config.APP_NAME, "error": "Invalid login request."},
            status_code=401,
        )
    principal = auth.authenticate(username.strip(), password, ip=ip)
    if principal is None:
        time.sleep(0.35)
        auth.audit(None, username.strip(), "login.failed", "", ip)
        return templates.TemplateResponse(
            request,
            "login.html",
            {"app_name": config.APP_NAME, "error": "نام کاربری یا رمز عبور اشتباه است."},
            status_code=401,
        )
    if auth.user_has_2fa(principal.id):
        pending_token = auth.make_pending_2fa_token(principal.id)
        return templates.TemplateResponse(
            request,
            "login_2fa.html",
            {"app_name": config.APP_NAME, "pending_token": pending_token, "error": ""},
        )
    auth.audit(principal.id, principal.username, "login.ok", "", ip)
    session_id = auth.create_session(principal, ip=ip, user_agent=request.headers.get("user-agent", ""))
    is_https = (request.headers.get("x-forwarded-proto", request.url.scheme) == "https")
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(
        SESSION_COOKIE,
        session_id,
        max_age=config.SESSION_TTL,
        httponly=True,
        samesite="lax",
        secure=is_https,
        path="/",
    )
    return resp


@app.post("/login/2fa", response_class=HTMLResponse)
def login_2fa_submit(request: Request, pending_token: str = Form(...), code: str = Form(...)):
    ip = _client_ip(request)
    uid = auth.verify_pending_2fa_token(pending_token)
    if uid is None:
        return templates.TemplateResponse(
            request,
            "login.html",
            {"app_name": config.APP_NAME, "error": "نشست تایید دو مرحله‌ای منقضی شد. دوباره وارد شوید."},
            status_code=401,
        )
    principal = auth.verify_2fa_code(uid, code)
    if principal is None:
        time.sleep(0.35)
        auth.audit(uid, "", "login.2fa.failed", "", ip)
        return templates.TemplateResponse(
            request,
            "login_2fa.html",
            {"app_name": config.APP_NAME, "pending_token": pending_token, "error": "کد تایید یا کد بازیابی نامعتبر است."},
            status_code=401,
        )
    auth.audit(principal.id, principal.username, "login.2fa.ok", "", ip)
    session_id = auth.create_session(principal, ip=ip, user_agent=request.headers.get("user-agent", ""))
    is_https = (request.headers.get("x-forwarded-proto", request.url.scheme) == "https")
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(
        SESSION_COOKIE,
        session_id,
        max_age=config.SESSION_TTL,
        httponly=True,
        samesite="lax",
        secure=is_https,
        path="/",
    )
    return resp


@app.get("/logout")
def logout(request: Request):
    sid = request.cookies.get(SESSION_COOKIE, "")
    principal = _current_principal(request)
    if principal:
        auth.audit(principal.id, principal.username, "logout.ok", "", _client_ip(request))
    if sid:
        auth.delete_session(sid)
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(SESSION_COOKIE, path="/")
    return resp


@app.get("/admin")
def admin_shortcut(request: Request):
    principal = _current_principal(request)
    if principal is None:
        return RedirectResponse("/login", status_code=303)
    return RedirectResponse("/?level=admin", status_code=303)


# --- Dashboard --------------------------------------------------------------------
@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, level: str = ""):
    principal = _current_principal(request)
    if principal is None:
        return RedirectResponse("/login", status_code=303)
    # Allow Admin to preview Admin / Reseller / User Level; Reseller can view Reseller / User Level.
    if level in ("admin", "reseller", "user"):
        if level == "admin" and not principal.is_admin:
            view_level = "reseller" if principal.is_reseller else "user"
        elif level == "reseller" and not (principal.is_admin or principal.is_reseller):
            view_level = "user"
        else:
            view_level = level
    else:
        view_level = principal.role
    stats = _dashboard_stats(principal)
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "app_name": config.APP_NAME,
            "principal": principal,
            "view_level": view_level,
            "stats": stats,
            "now": time.time(),
        },
    )


def _dashboard_stats(principal: auth.Principal) -> dict:
    from .sysops import get_sysops
    from .sysops.base import ServiceStatus

    with database.connect() as conn:
        users = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        domains_all = conn.execute("SELECT COUNT(*) AS c FROM domains").fetchone()["c"]
        domains_mine = conn.execute("SELECT COUNT(*) AS c FROM domains WHERE user_id = ?",
                                    (principal.id,)).fetchone()["c"]
        mysql_mine = conn.execute("SELECT COUNT(*) AS c FROM mysql_databases WHERE user_id = ?",
                                  (principal.id,)).fetchone()["c"]
        mail_mine = conn.execute("SELECT COUNT(*) AS c FROM email_accounts WHERE user_id = ?",
                                 (principal.id,)).fetchone()["c"]
        ftp_mine = conn.execute("SELECT COUNT(*) AS c FROM ftp_accounts WHERE user_id = ?",
                                (principal.id,)).fetchone()["c"]
        backups_mine = conn.execute("SELECT COUNT(*) AS c FROM backups WHERE user_id = ?",
                                    (principal.id,)).fetchone()["c"]

    services = []
    for name in ("nginx", "mariadb", "dovecot", "exim4", "php8.1-fpm", "pure-ftpd"):
        try:
            services.append(get_sysops().service_status(name))
        except Exception:
            services.append(ServiceStatus(name=name, running=False, detail="error"))

    return {
        "users": users,
        "domains": domains_all,
        "domains_mine": domains_mine,
        "mysql_mine": mysql_mine,
        "mail_mine": mail_mine,
        "ftp_mine": ftp_mine,
        "backups_mine": backups_mine,
        "services": services,
        "role": principal.role,
    }
