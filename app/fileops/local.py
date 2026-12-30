"""Local filesystem backend for the file manager (dev/simulation)."""
from __future__ import annotations

import os
import shutil
import stat
from pathlib import Path

from .base import FileEntry, FileOps


class LocalFileOps(FileOps):
    def list_dir(self, path: str) -> list[FileEntry]:
        p = Path(path)
        if not p.is_dir():
            return []
        entries: list[FileEntry] = []
        for child in sorted(p.iterdir(), key=lambda c: (not c.is_dir(), c.name.lower())):
            try:
                st = child.stat()
                entries.append(FileEntry(
                    name=child.name,
                    path=str(child),
                    is_dir=child.is_dir(),
                    size=st.st_size if child.is_file() else 0,
                    modified=st.st_mtime,
                    mode=f"{stat.S_IMODE(st.st_mode):04o}",
                ))
            except OSError:
                continue
        return entries

    def read_file(self, path: str) -> str:
        return Path(path).read_text(encoding="utf-8", errors="replace")

    def write_file(self, path: str, content: str) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    def write_bytes(self, path: str, data: bytes) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    def read_bytes(self, path: str) -> bytes:
        return Path(path).read_bytes()

    def delete(self, path: str) -> None:
        p = Path(path)
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
        elif p.exists():
            p.unlink()

    def mkdir(self, path: str) -> None:
        Path(path).mkdir(parents=True, exist_ok=True)

    def exists(self, path: str) -> bool:
        return Path(path).exists()

    def is_dir(self, path: str) -> bool:
        return Path(path).is_dir()

    def rename(self, src: str, dst: str) -> None:
        Path(src).rename(dst)

    def copy(self, src: str, dst: str) -> None:
        sp = Path(src)
        dp = Path(dst)
        if sp.is_dir():
            shutil.copytree(sp, dp, dirs_exist_ok=True)
        else:
            dp.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(sp, dp)

    def chmod(self, path: str, mode_octal: str) -> None:
        os.chmod(path, int(mode_octal, 8))
