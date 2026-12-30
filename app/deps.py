"""Shared route dependencies (auth guards).

Centralises the session->principal lookup so routers stay thin and the
authentication contract lives in one place.
"""
from __future__ import annotations

from fastapi import HTTPException, Request

from . import auth

SESSION_COOKIE = "hp_session"


def current_principal(request: Request):
    """Return the Principal for the request cookie or Bearer API token, or None."""
    p = auth.get_principal_by_session(request.cookies.get(SESSION_COOKIE, ""))
    if p is not None:
        return p
    auth_hdr = request.headers.get("authorization", "")
    if auth_hdr.lower().startswith("bearer "):
        return auth.get_principal_by_api_token(auth_hdr[7:].strip())
    return None


def require_login(request: Request) -> auth.Principal:
    principal = current_principal(request)
    if principal is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return principal


def require_admin(request: Request) -> auth.Principal:
    principal = require_login(request)
    if not principal.is_admin:
        raise HTTPException(status_code=403, detail="Admin only")
    return principal