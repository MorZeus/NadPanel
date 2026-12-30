"""Admin Plugin Manager: safe manifest-based plugin registration, enable/disable, and uninstall."""
from __future__ import annotations

import re
import time
from urllib.parse import quote

from fastapi import APIRouter, Request, Form
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import auth, database, deps

router = APIRouter(prefix="/admin/plugins", tags=["admin-plugins"])
from ..templating import templates

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,40}$")


@router.get("")
def plugins_page(request: Request, msg: str = "", kind: str = "ok"):
    principal = deps.require_admin(request)
    with database.connect() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM plugins ORDER BY id DESC").fetchall()]
    return templates.TemplateResponse(
        request,
        "admin_plugins.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "plugins",
            "plugins": rows,
            "msg": msg,
            "kind": kind,
        },
    )


@router.post("/install")
def install_plugin(
    request: Request,
    slug: str = Form(...),
    name: str = Form(...),
    version: str = Form("1.0.0"),
    author: str = Form(""),
    description: str = Form(""),
):
    principal = deps.require_admin(request)
    clean_slug = (slug or "").strip().lower()
    if not _SLUG_RE.match(clean_slug):
        return RedirectResponse("/admin/plugins?msg=" + quote("شناسه پلاگین نامعتبر است") + "&kind=error", status_code=303)
    try:
        with database.connect() as conn:
            conn.execute(
                "INSERT INTO plugins (slug, name, version, description, author, enabled, installed_at)"
                " VALUES (?, ?, ?, ?, ?, 1, ?)",
                (clean_slug, name.strip()[:80], version.strip()[:24], description.strip()[:300], author.strip()[:80], time.time()),
            )
            conn.commit()
    except Exception:
        return RedirectResponse("/admin/plugins?msg=" + quote("این پلاگین قبلاً نصب شده است") + "&kind=error", status_code=303)
    auth.audit(principal.id, principal.username, "plugin.install", clean_slug, request.client.host if request.client else "")
    return RedirectResponse("/admin/plugins?msg=" + quote(f"پلاگین {clean_slug} نصب شد") + "&kind=ok", status_code=303)


@router.post("/{plugin_id}/toggle")
def toggle_plugin(request: Request, plugin_id: int):
    principal = deps.require_admin(request)
    with database.connect() as conn:
        row = conn.execute("SELECT slug, enabled FROM plugins WHERE id = ?", (plugin_id,)).fetchone()
        if row:
            new_state = 0 if row["enabled"] else 1
            conn.execute("UPDATE plugins SET enabled = ? WHERE id = ?", (new_state, plugin_id))
            conn.commit()
            auth.audit(principal.id, principal.username, "plugin.toggle", f"{row['slug']}={new_state}", request.client.host if request.client else "")
    return RedirectResponse("/admin/plugins?msg=" + quote("وضعیت پلاگین تغییر کرد") + "&kind=ok", status_code=303)


@router.post("/{plugin_id}/uninstall")
def uninstall_plugin(request: Request, plugin_id: int):
    principal = deps.require_admin(request)
    with database.connect() as conn:
        row = conn.execute("SELECT slug FROM plugins WHERE id = ?", (plugin_id,)).fetchone()
        conn.execute("DELETE FROM plugins WHERE id = ?", (plugin_id,))
        conn.commit()
    if row:
        auth.audit(principal.id, principal.username, "plugin.uninstall", row["slug"], request.client.host if request.client else "")
    return RedirectResponse("/admin/plugins?msg=" + quote("پلاگین حذف شد") + "&kind=ok", status_code=303)
