"""FileOps driver factory (mirrors the sysops factory pattern)."""
from __future__ import annotations

from .. import config
from .base import FileOps, FileEntry

_driver: FileOps | None = None


def get_fileops() -> FileOps:
    global _driver
    if _driver is None:
        if config.SYSOPS_MODE in ("ssh", "local_sudo"):
            from .sftp import SshFileOps
            _driver = SshFileOps()
        else:
            from .local import LocalFileOps
            _driver = LocalFileOps()
    return _driver


def reset_fileops() -> None:
    global _driver
    _driver = None


__all__ = ["get_fileops", "reset_fileops", "FileOps", "FileEntry"]
