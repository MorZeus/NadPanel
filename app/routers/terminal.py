"""DirectAdmin-style Web Terminal (User Level -> System Info & Files -> Terminal)."""
from __future__ import annotations

import json
import shlex

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse

from .. import auth, config, database, deps
from ..sysops import get_sysops
from ..templating import templates

router = APIRouter(prefix="/terminal", tags=["terminal"])

_FORBIDDEN_FOR_USER = ("rm -rf /", "mkfs", "dd if=", ":(){", "shutdown", "reboot", "passwd ", "sudo ")


def _has_ssh_access(principal: auth.Principal) -> bool:
    if principal.is_admin:
        return True
    with database.connect() as conn:
        row = conn.execute("SELECT limits_json FROM users WHERE id = ?", (principal.id,)).fetchone()
    limits = json.loads(row["limits_json"] or "{}") if row and row["limits_json"] else {}
    return limits.get("ssh") == "ON"


@router.get("", response_class=HTMLResponse)
@router.post("", response_class=HTMLResponse)
def terminal_page(request: Request, cmd: str = Form("")):
    principal = deps.require_login(request)
    allowed = _has_ssh_access(principal)
    output = ""
    err_msg = ""
    command = (cmd or "").strip()

    if command:
        if not allowed:
            err_msg = "SSH / Terminal access is disabled for your account."
        elif not principal.is_admin and any(bad in command.lower() for bad in _FORBIDDEN_FOR_USER):
            err_msg = "Command blocked by security policy."
        else:
            auth.audit(principal.id, principal.username, "terminal.exec", command[:200], "")
            if config.SYSOPS_MODE in ("ssh", "local_sudo"):
                drv = get_sysops()
                try:
                    if principal.is_admin:
                        _, out, err = drv._exec(command, sudo=False, timeout=15.0, check=False)
                    else:
                        # Run confined as the Linux user inside their home
                        _, out, err = drv._exec(
                            f"su -s /bin/bash {shlex.quote(principal.username)} -c {shlex.quote(command)}",
                            sudo=True, timeout=15.0, check=False,
                        )
                    output = (out or "") + (("\n" + err) if err else "")
                except Exception as exc:
                    err_msg = str(exc)
            else:
                output = f"[dev] $ {command}\nOK (simulated)"

    return templates.TemplateResponse(
        request,
        "terminal.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "tools",
            "allowed": allowed,
            "command": command,
            "output": output.strip(),
            "err_msg": err_msg,
        },
    )
