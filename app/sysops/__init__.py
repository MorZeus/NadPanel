"""SysOps driver factory.

Returns the active operating-system adapter based on ``config.SYSOPS_MODE``:
  * "dev" -> DevSysOps (simulates locally; default, safe for development)
  * "ssh" -> SshSysOps (real Linux host)

The driver is created lazily and cached for the process lifetime.
"""
from __future__ import annotations

import os

from .. import config
from .base import SysOps, ServiceStatus, MailboxInfo

_driver: SysOps | None = None


def get_sysops() -> SysOps:
    global _driver
    if _driver is None:
        mode = config.SYSOPS_MODE
        if mode == "local_sudo":
            from .local_sudo import LocalSudoSysOps
            _driver = LocalSudoSysOps()
        elif mode == "ssh":
            from .ssh import SshSysOps
            _driver = SshSysOps(
                host=config.SSH_HOST,
                user=config.SSH_USER,
                password=os.getenv("HP_SSH_PASS"),
            )
        else:
            from .dev import DevSysOps
            _driver = DevSysOps()
    return _driver


def reset_sysops() -> None:
    """Reset the cached driver (used by tests / mode switches)."""
    global _driver
    _driver = None


__all__ = ["get_sysops", "reset_sysops", "SysOps", "ServiceStatus", "MailboxInfo"]
