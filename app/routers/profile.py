"""User profile routes: password, 2FA (TOTP), active sessions, and API tokens."""
from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Request, Form
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import auth, database, deps, totp
from ..services import users as user_service

router = APIRouter(prefix="/user", tags=["profile"])
from ..templating import templates


def _render_profile(
    request: Request,
    principal: auth.Principal,
    msg: str = "",
    kind: str = "ok",
    pending_secret: str = "",
    pending_uri: str = "",
    recovery_codes: list[str] | None = None,
    new_token: str = "",
):
    row = user_service.get_user(principal.id)
    sid = request.cookies.get("hp_session", "")
    sessions = auth.list_user_sessions(principal.id, sid)
    tokens = auth.list_api_tokens(principal.id)
    has_2fa = auth.user_has_2fa(principal.id)
    pending_qr_svg = ""
    if pending_uri:
        try:
            import io, segno
            buf = io.BytesIO()
            segno.make(pending_uri).save(buf, kind="svg", scale=4, border=2, xmldecl=False, dark="#111111", light="#ffffff")
            pending_qr_svg = buf.getvalue().decode("utf-8")
        except Exception:
            pending_qr_svg = ""
    return templates.TemplateResponse(
        request,
        "profile.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "profile",
            "profile": row,
            "msg": msg,
            "kind": kind,
            "has_2fa": has_2fa,
            "pending_secret": pending_secret,
            "pending_uri": pending_uri,
            "pending_qr_svg": pending_qr_svg,
            "recovery_codes": recovery_codes or [],
            "sessions": sessions,
            "tokens": tokens,
            "new_token": new_token,
        },
    )


@router.get("/login-history")
def login_history_page(request: Request):
    principal = deps.require_login(request)
    with database.connect() as conn:
        rows = [dict(r) for r in conn.execute(
            "SELECT action, detail, ip, created_at FROM audit_log"
            " WHERE (user_id = ? OR username = ?) AND action LIKE 'login.%'"
            " ORDER BY id DESC LIMIT 100",
            (principal.id, principal.username),
        ).fetchall()]
    return templates.TemplateResponse(
        request,
        "login_history.html",
        {"app_name": "NadPanel", "principal": principal, "active": "profile", "history": rows},
    )


@router.get("/profile")
def profile_page(request: Request, msg: str = "", kind: str = "ok"):
    principal = deps.require_login(request)
    return _render_profile(request, principal, msg=msg, kind=kind)


@router.post("/profile/password")
def change_password(request: Request, current_password: str = Form(...), new_password: str = Form(...), confirm_password: str = Form(...)):
    principal = deps.require_login(request)
    if new_password != confirm_password:
        return RedirectResponse("/user/profile?msg=Passwords+do+not+match&kind=error", status_code=303)
    check = auth.authenticate(principal.username, current_password, ip="profile")
    if check is None:
        return RedirectResponse("/user/profile?msg=" + quote("رمز فعلی اشتباه است") + "&kind=error", status_code=303)
    try:
        user_service.set_password(principal.id, new_password, actor=principal)
    except user_service.UserServiceError as exc:
        return RedirectResponse("/user/profile?msg=" + quote(str(exc)) + "&kind=error", status_code=303)
    return RedirectResponse("/user/profile?msg=" + quote("رمز عبور تغییر کرد") + "&kind=ok", status_code=303)


@router.post("/profile/2fa/start")
def start_2fa(request: Request):
    principal = deps.require_login(request)
    secret = totp.generate_secret()
    uri = totp.provisioning_uri(secret, principal.username)
    is_en = request.cookies.get("hp_lang") == "en"
    return _render_profile(
        request,
        principal,
        msg="Register the secret key in your Authenticator app and confirm with the 6-digit code." if is_en else "کلید زیر را در برنامه Authenticator ثبت کرده و کد ۶ رقمی را تایید کنید.",
        pending_secret=secret,
        pending_uri=uri,
    )


@router.post("/profile/2fa/confirm")
def confirm_2fa(request: Request, secret: str = Form(...), code: str = Form(...)):
    principal = deps.require_login(request)
    is_en = request.cookies.get("hp_lang") == "en"
    if not totp.verify_totp(secret, code):
        return _render_profile(
            request,
            principal,
            msg="Invalid verification code." if is_en else "کد تایید نامعتبر است.",
            kind="error",
            pending_secret=secret,
            pending_uri=totp.provisioning_uri(secret, principal.username),
        )
    recovery_codes = totp.generate_recovery_codes()
    auth.enable_2fa(principal.id, secret, recovery_codes)
    auth.audit(principal.id, principal.username, "2fa.enabled", "", request.client.host if request.client else "")
    return _render_profile(
        request,
        principal,
        msg="Two-Factor Authentication enabled. Save these recovery codes in a safe place." if is_en else "احراز هویت دو مرحله‌ای فعال شد. کدهای بازیابی زیر را در جای امن ذخیره کنید.",
        recovery_codes=recovery_codes,
    )


@router.post("/profile/2fa/disable")
def disable_2fa(request: Request, password: str = Form(...)):
    from .. import security
    principal = deps.require_login(request)
    with database.connect() as conn:
        row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (principal.id,)).fetchone()
    pw_ok = bool(row and security.verify_password(password, row["password_hash"]))
    totp_ok = (auth.verify_2fa_code(principal.id, password.strip()) is not None) if not pw_ok else False
    if not pw_ok and not totp_ok:
        return RedirectResponse("/user/profile?msg=" + quote("رمز عبور اشتباه است") + "&kind=error", status_code=303)
    auth.disable_2fa(principal.id)
    auth.audit(principal.id, principal.username, "2fa.disabled", "", request.client.host if request.client else "")
    return RedirectResponse("/user/profile?msg=" + quote("احراز هویت دو مرحله‌ای غیرفعال شد") + "&kind=ok", status_code=303)


@router.post("/profile/sessions/revoke-others")
def revoke_other_sessions(request: Request):
    principal = deps.require_login(request)
    sid = request.cookies.get("hp_session", "")
    count = auth.revoke_other_sessions(principal.id, sid)
    auth.audit(principal.id, principal.username, "sessions.revoke_others", f"count={count}", request.client.host if request.client else "")
    return RedirectResponse("/user/profile?msg=" + quote(f"{count} نشست دیگر لغو شد") + "&kind=ok", status_code=303)


@router.post("/profile/sessions/{session_id}/revoke")
def revoke_session(request: Request, session_id: str):
    principal = deps.require_login(request)
    auth.revoke_user_session(principal.id, session_id)
    auth.audit(principal.id, principal.username, "sessions.revoke", f"sid={session_id[:10]}", request.client.host if request.client else "")
    return RedirectResponse("/user/profile?msg=" + quote("نشست لغو شد") + "&kind=ok", status_code=303)


@router.post("/profile/tokens/create")
def create_token(request: Request, name: str = Form(...), scopes: str = Form("read"), ttl_days: int = Form(90)):
    principal = deps.require_login(request)
    tid, raw = auth.create_api_token(principal.id, name, scopes, ttl_days)
    auth.audit(principal.id, principal.username, "api_token.create", f"id={tid} scopes={scopes}", request.client.host if request.client else "")
    return _render_profile(
        request,
        principal,
        msg="توکن API ساخته شد. این توکن فقط یک‌بار نمایش داده می‌شود:",
        new_token=raw,
    )


@router.post("/profile/tokens/{token_id}/revoke")
def revoke_token(request: Request, token_id: int):
    principal = deps.require_login(request)
    auth.revoke_api_token(principal.id, token_id)
    auth.audit(principal.id, principal.username, "api_token.revoke", f"id={token_id}", request.client.host if request.client else "")
    return RedirectResponse("/user/profile?msg=" + quote("توکن لغو شد") + "&kind=ok", status_code=303)
