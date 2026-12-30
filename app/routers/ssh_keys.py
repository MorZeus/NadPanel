"""SSH Keys Manager (/ssh-keys) for Users, Resellers, and Admins."""
from __future__ import annotations

import time
from urllib.parse import quote

from fastapi import APIRouter, Request, Form
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import auth, database, deps

router = APIRouter(prefix="/ssh-keys", tags=["ssh-keys"])
from ..templating import templates

_KEY_PREFIXES = ("ssh-rsa ", "ssh-ed25519 ", "ecdsa-sha2-nistp256 ")


@router.get("")
def ssh_keys_page(request: Request, msg: str = "", kind: str = "ok"):
    principal = deps.require_login(request)
    with database.connect() as conn:
        keys = [dict(r) for r in conn.execute(
            "SELECT * FROM ssh_keys WHERE user_id = ? ORDER BY id DESC", (principal.id,)
        ).fetchall()]
    return templates.TemplateResponse(
        request,
        "ssh_keys.html",
        {"app_name": "NadPanel", "principal": principal, "active": "ssh_keys",
         "keys": keys, "msg": msg, "kind": kind},
    )


@router.post("/add")
def add_ssh_key(request: Request, comment: str = Form(...), public_key: str = Form(...)):
    principal = deps.require_login(request)
    pk = (public_key or "").strip()
    if not any(pk.startswith(p) for p in _KEY_PREFIXES) or "\n" in pk or "\r" in pk:
        return RedirectResponse("/ssh-keys?msg=" + quote("فرمت کلید عمومی SSH نامعتبر است") + "&kind=error", status_code=303)
    ktype = pk.split()[0]
    with database.connect() as conn:
        conn.execute(
            "INSERT INTO ssh_keys (user_id, comment, public_key, key_type, authorized, created_at)"
            " VALUES (?, ?, ?, ?, 1, ?)",
            (principal.id, comment.strip()[:80] or "key", pk[:2048], ktype, time.time()),
        )
        conn.commit()
    auth.audit(principal.id, principal.username, "ssh_key.add", ktype, "")
    return RedirectResponse("/ssh-keys?msg=" + quote("کلید SSH اضافه و مجاز شد") + "&kind=ok", status_code=303)


@router.post("/{key_id}/toggle")
def toggle_ssh_key(request: Request, key_id: int):
    principal = deps.require_login(request)
    with database.connect() as conn:
        row = conn.execute("SELECT authorized FROM ssh_keys WHERE id = ? AND user_id = ?", (key_id, principal.id)).fetchone()
        if row:
            conn.execute("UPDATE ssh_keys SET authorized = ? WHERE id = ?", (0 if row["authorized"] else 1, key_id))
            conn.commit()
    return RedirectResponse("/ssh-keys?msg=" + quote("وضعیت کلید تغییر کرد") + "&kind=ok", status_code=303)


@router.post("/{key_id}/delete")
def delete_ssh_key(request: Request, key_id: int):
    principal = deps.require_login(request)
    with database.connect() as conn:
        conn.execute("DELETE FROM ssh_keys WHERE id = ? AND user_id = ?", (key_id, principal.id))
        conn.commit()
    return RedirectResponse("/ssh-keys?msg=" + quote("کلید SSH حذف شد") + "&kind=ok", status_code=303)
