"""Login Keys Manager (/login-keys) — DirectAdmin CMD_LOGIN_KEYS equivalent."""
from __future__ import annotations

import re
import secrets
import time
from urllib.parse import quote

from fastapi import APIRouter, Request, Form
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import auth, database, deps, security

router = APIRouter(prefix="/login-keys", tags=["login-keys"])
from ..templating import templates

_KEY_NAME_RE = re.compile(r"^[a-zA-Z0-9_-]{2,40}$")


@router.get("")
def login_keys_page(request: Request, msg: str = "", kind: str = "ok", new_key: str = ""):
    principal = deps.require_login(request)
    with database.connect() as conn:
        keys = [dict(r) for r in conn.execute(
            "SELECT id, key_name, allow_cmds, expires_at, created_at FROM login_keys WHERE user_id = ? ORDER BY id DESC",
            (principal.id,),
        ).fetchall()]
    return templates.TemplateResponse(
        request,
        "login_keys.html",
        {"app_name": "NadPanel", "principal": principal, "active": "login_keys",
         "keys": keys, "msg": msg, "kind": kind, "new_key": new_key},
    )


@router.post("/create")
def create_login_key(
    request: Request,
    key_name: str = Form(...),
    allow_cmds: str = Form("ALL"),
    ttl_days: int = Form(30),
):
    principal = deps.require_login(request)
    kname = (key_name or "").strip()
    if not _KEY_NAME_RE.match(kname):
        return RedirectResponse("/login-keys?msg=" + quote("نام کلید نامعتبر است") + "&kind=error", status_code=303)
    raw_secret = f"lk_{secrets.token_urlsafe(18)}"
    khash = security.hash_password(raw_secret)
    now = time.time()
    exp = now + (max(1, int(ttl_days)) * 86400) if ttl_days > 0 else 0.0
    try:
        with database.connect() as conn:
            conn.execute(
                "INSERT INTO login_keys (user_id, key_name, key_hash, allow_cmds, expires_at, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (principal.id, kname, khash, allow_cmds.strip()[:200] or "ALL", exp, now),
            )
            conn.commit()
    except Exception:
        return RedirectResponse("/login-keys?msg=" + quote("کلیدی با این نام قبلاً وجود دارد") + "&kind=error", status_code=303)
    auth.audit(principal.id, principal.username, "login_key.create", kname, "")
    return templates.TemplateResponse(
        request,
        "login_keys.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "login_keys",
            "keys": [dict(r) for r in database.connect().execute(
                "SELECT id, key_name, allow_cmds, expires_at, created_at FROM login_keys WHERE user_id = ? ORDER BY id DESC",
                (principal.id,),
            ).fetchall()],
            "msg": "کلید ورود ساخته شد. رمز زیر فقط یک‌بار نمایش داده می‌شود:",
            "kind": "ok",
            "new_key": raw_secret,
        },
    )


@router.post("/{kid}/delete")
def delete_login_key(request: Request, kid: int):
    principal = deps.require_login(request)
    with database.connect() as conn:
        conn.execute("DELETE FROM login_keys WHERE id = ? AND user_id = ?", (kid, principal.id))
        conn.commit()
    return RedirectResponse("/login-keys?msg=" + quote("کلید ورود حذف شد") + "&kind=ok", status_code=303)
