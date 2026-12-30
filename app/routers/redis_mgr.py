"""Per-user isolated Redis instance manager over Unix socket (DirectAdmin-style)."""
from __future__ import annotations

import re
import shlex
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .. import auth, config, database, deps
from ..sysops import get_sysops
from ..templating import templates

router = APIRouter(prefix="/redis", tags=["redis"])

_UNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")


def _ensure_table() -> None:
    with database.connect() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS redis_instances ("
            " user_id INTEGER PRIMARY KEY,"
            " enabled INTEGER NOT NULL DEFAULT 0,"
            " maxmemory_mb INTEGER NOT NULL DEFAULT 128,"
            " updated_at REAL NOT NULL DEFAULT (strftime('%s','now'))"
            ")"
        )
        conn.commit()


def _sock_path(username: str) -> str:
    return f"/run/redis-nadpanel/{username}.sock"


def _pid_path(username: str) -> str:
    return f"/run/redis-nadpanel/{username}.pid"


def _back(msg: str = "", kind: str = "ok") -> RedirectResponse:
    return RedirectResponse(f"/redis?msg={quote(msg)}&kind={kind}", status_code=303)


@router.get("", response_class=HTMLResponse)
def redis_page(request: Request, msg: str = "", kind: str = "ok"):
    principal = deps.require_login(request)
    _ensure_table()
    uname = principal.username.lower()
    sock = _sock_path(uname)
    with database.connect() as conn:
        row = conn.execute("SELECT * FROM redis_instances WHERE user_id = ?", (principal.id,)).fetchone()
    enabled = bool(row["enabled"]) if row else False
    running = False
    mem_used = "—"
    if config.SYSOPS_MODE == "ssh" and _UNAME_RE.match(uname):
        drv = get_sysops()
        _, ping, _ = drv._exec(f"redis-cli -s {shlex.quote(sock)} ping 2>/dev/null || true", sudo=True, check=False)
        running = (ping.strip() == "PONG")
        if running:
            _, info, _ = drv._exec(
                f"redis-cli -s {shlex.quote(sock)} info memory 2>/dev/null | grep used_memory_human || true",
                sudo=True, check=False,
            )
            if ":" in info:
                mem_used = info.strip().split(":", 1)[1].strip()
    elif enabled:
        running = True
        mem_used = "1.2M (dev)"

    return templates.TemplateResponse(
        request,
        "redis_mgr.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "apps",
            "enabled": enabled,
            "running": running,
            "sock_path": sock,
            "mem_used": mem_used,
            "msg": msg,
            "kind": kind,
        },
    )


@router.post("/enable")
def redis_enable(request: Request):
    principal = deps.require_login(request)
    _ensure_table()
    uname = principal.username.lower()
    if not _UNAME_RE.match(uname):
        return _back("Invalid username.", "error")
    sock = _sock_path(uname)
    pid = _pid_path(uname)
    if config.SYSOPS_MODE == "ssh":
        drv = get_sysops()
        try:
            drv._exec(
                f"mkdir -p /run/redis-nadpanel && chmod 0755 /run/redis-nadpanel && "
                f"(redis-cli -s {shlex.quote(sock)} ping >/dev/null 2>&1 || "
                f"redis-server --daemonize yes --port 0 --unixsocket {shlex.quote(sock)} "
                f"--unixsocketperm 0770 --pidfile {shlex.quote(pid)} "
                f"--maxmemory 128mb --maxmemory-policy allkeys-lru --save '' --dir /tmp)",
                sudo=True,
            )
            drv._exec(f"chgrp www-data {shlex.quote(sock)} 2>/dev/null || true", sudo=True, check=False)
        except Exception as exc:
            return _back(f"Redis start failed: {exc}", "error")

    with database.connect() as conn:
        conn.execute(
            "INSERT INTO redis_instances (user_id, enabled) VALUES (?, 1) "
            "ON CONFLICT(user_id) DO UPDATE SET enabled = 1, updated_at = strftime('%s','now')",
            (principal.id,),
        )
        conn.commit()
    auth.audit(principal.id, principal.username, "redis.enable", sock, "")
    return _back("Isolated Redis instance enabled.", "ok")


@router.post("/disable")
def redis_disable(request: Request):
    principal = deps.require_login(request)
    _ensure_table()
    uname = principal.username.lower()
    sock = _sock_path(uname)
    pid = _pid_path(uname)
    if config.SYSOPS_MODE == "ssh" and _UNAME_RE.match(uname):
        drv = get_sysops()
        drv._exec(f"redis-cli -s {shlex.quote(sock)} shutdown nosave 2>/dev/null || true", sudo=True, check=False)
        drv._exec(f"rm -f {shlex.quote(sock)} {shlex.quote(pid)}", sudo=True, check=False)
    with database.connect() as conn:
        conn.execute(
            "INSERT INTO redis_instances (user_id, enabled) VALUES (?, 0) "
            "ON CONFLICT(user_id) DO UPDATE SET enabled = 0, updated_at = strftime('%s','now')",
            (principal.id,),
        )
        conn.commit()
    auth.audit(principal.id, principal.username, "redis.disable", sock, "")
    return _back("Redis instance stopped.", "ok")


@router.post("/flush")
def redis_flush(request: Request):
    principal = deps.require_login(request)
    uname = principal.username.lower()
    sock = _sock_path(uname)
    if config.SYSOPS_MODE == "ssh" and _UNAME_RE.match(uname):
        drv = get_sysops()
        drv._exec(f"redis-cli -s {shlex.quote(sock)} flushall", sudo=True, check=False)
    auth.audit(principal.id, principal.username, "redis.flush", sock, "")
    return _back("Redis cache flushed.", "ok")
