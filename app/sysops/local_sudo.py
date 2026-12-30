"""Direct local-Linux SysOps driver using ``sudo -n`` (zero SSH overhead).

Inherits all command builders and safety validators from ``SshSysOps``,
overriding only ``_exec`` to invoke ``subprocess.run`` directly on the host.
"""
from __future__ import annotations

import subprocess
from typing import Optional

from .ssh import SshSysOps, SshError


class LocalSudoSysOps(SshSysOps):
    """In-host Linux driver when NadPanel runs directly on the managed server."""

    def __init__(self) -> None:
        super().__init__(host="127.0.0.1", user="root")

    def _exec(
        self,
        cmd: str,
        *,
        sudo: bool = False,
        stdin_data: Optional[str] = None,
        timeout: Optional[float] = None,
        check: bool = True,
    ) -> tuple[int, str, str]:
        argv = ["sudo", "-n", "sh", "-c", cmd] if sudo else ["sh", "-c", cmd]
        res = subprocess.run(
            argv,
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout or 30.0,
        )
        if check and res.returncode != 0:
            raise SshError(f"command failed ({res.returncode}): {(res.stderr or res.stdout).strip()}")
        return res.returncode, res.stdout, res.stderr
