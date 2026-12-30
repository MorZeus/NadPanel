"""Abstract filesystem operations for the file manager.

Two backends implement this interface:
  * local — the dev/simulation filesystem (works on any OS)
  * sftp  — a real remote Linux host via SSH/sudo (with symlink-escape guard)
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class FileEntry:
    name: str
    path: str
    is_dir: bool
    size: int
    modified: float
    mode: str = "0644"


class FileOps(ABC):
    @abstractmethod
    def list_dir(self, path: str) -> list[FileEntry]: ...

    @abstractmethod
    def read_file(self, path: str) -> str: ...

    @abstractmethod
    def write_file(self, path: str, content: str) -> None: ...

    @abstractmethod
    def write_bytes(self, path: str, data: bytes) -> None: ...

    @abstractmethod
    def read_bytes(self, path: str) -> bytes: ...

    @abstractmethod
    def delete(self, path: str) -> None: ...

    @abstractmethod
    def mkdir(self, path: str) -> None: ...

    @abstractmethod
    def exists(self, path: str) -> bool: ...

    @abstractmethod
    def is_dir(self, path: str) -> bool: ...

    @abstractmethod
    def rename(self, src: str, dst: str) -> None: ...

    @abstractmethod
    def copy(self, src: str, dst: str) -> None: ...

    @abstractmethod
    def chmod(self, path: str, mode_octal: str) -> None: ...
