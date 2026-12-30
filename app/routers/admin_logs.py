"""Admin Live Log Viewer routes."""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.templating import Jinja2Templates

from .. import deps
from ..sysops import get_sysops

router = APIRouter(prefix="/admin/logs", tags=["admin-logs"])
from ..templating import templates

LOG_KEYS = ("nginx_access", "nginx_error", "php_fpm", "exim", "auth")


@router.get("")
def logs_page(request: Request, log_key: str = "nginx_error", lines: int = 80):
    principal = deps.require_admin(request)
    if log_key not in LOG_KEYS:
        log_key = "nginx_error"
    try:
        content = get_sysops().tail_log(log_key, lines=lines)
    except Exception as exc:
        content = f"Error reading log: {exc}"
    return templates.TemplateResponse(
        request,
        "admin_logs.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "logs",
            "log_key": log_key,
            "log_keys": LOG_KEYS,
            "lines": lines,
            "content": content,
        },
    )
