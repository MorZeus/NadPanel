"""File manager service with strict path-security and domain webroot mapping.

Every user-supplied path is treated as UNTRUSTED. The service:
  * rejects null bytes and absolute paths
  * normalises and rejects any ``..`` traversal
  * enforces domain ownership from SQLite for ``domains/<domain>/...``
  * verifies realpath confinement against symlink escapes on both local and SSH
"""
from __future__ import annotations

import os
import posixpath
import re
from pathlib import Path, PurePosixPath

from .. import config, database
from ..fileops import get_fileops
from ..fileops.base import FileEntry


class FileServiceError(ValueError):
    """Raised for invalid or unsafe file operations."""


TEXT_EXT = {
    ".txt", ".md", ".html", ".htm", ".css", ".js", ".ts", ".jsx", ".tsx",
    ".json", ".xml", ".yml", ".yaml", ".ini", ".conf", ".cnf", ".php",
    ".py", ".sh", ".bash", ".sql", ".csv", ".log", ".htaccess", ".env",
    ".toml", ".svg",
}
IMAGE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp"}
MAX_READ_BYTES = 2 * 1024 * 1024     # 2 MB editor preview cap
MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB upload cap
_MODE_RE = re.compile(r"^[0-7]{3,4}$")


def _user_domains(username: str) -> list[str]:
    with database.connect() as conn:
        u = conn.execute("SELECT id, role FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
        if not u:
            return []
        if u["role"] == "admin":
            rows = conn.execute("SELECT domain FROM domains ORDER BY domain").fetchall()
        else:
            rows = conn.execute(
                "SELECT domain FROM domains WHERE user_id = ? ORDER BY domain", (u["id"],)
            ).fetchall()
        return [r["domain"] for r in rows]


def _home_base(username: str) -> str:
    username = (username or "").strip().lower()
    if not username or not all(c.isalnum() or c in "-_." for c in username):
        raise FileServiceError("Invalid username for home path.")
    if config.SYSOPS_MODE in ("ssh", "local_sudo"):
        return f"/home/{username}"
    root = config.DATA_DIR / "home" / username
    root.mkdir(parents=True, exist_ok=True)
    return str(root)


def _domain_base(domain: str) -> str:
    if config.SYSOPS_MODE in ("ssh", "local_sudo"):
        return f"/var/www/{domain}"
    root = config.TENANTS_DIR / domain
    root.mkdir(parents=True, exist_ok=True)
    return str(root)


def _sanitize_rel(rel: str) -> str:
    rel = (rel or "").replace("\x00", "")
    if rel.startswith("/") or (len(rel) > 1 and rel[1] == ":"):
        raise FileServiceError("Absolute paths are not allowed.")
    parts: list[str] = []
    for seg in PurePosixPath(rel.replace("\\", "/")).parts:
        if seg == "..":
            raise FileServiceError("Path traversal outside home is forbidden.")
        if seg in (".", ""):
            continue
        parts.append(seg)
    return "/".join(parts)


def _join_and_guard(base: str, sub_rel: str) -> str:
    if config.SYSOPS_MODE in ("ssh", "local_sudo"):
        joined = posixpath.normpath(posixpath.join(base, sub_rel)) if sub_rel else base
        if joined != base and not joined.startswith(base.rstrip("/") + "/"):
            raise FileServiceError("Path traversal outside home is forbidden.")
        fo = get_fileops()
        if hasattr(fo, "realpath") and fo.exists(joined):
            real_base = fo.realpath(base)
            real_target = fo.realpath(joined)
            if real_target != real_base and not real_target.startswith(real_base.rstrip("/") + "/"):
                raise FileServiceError("Symlink escape outside allowed root is forbidden.")
        return joined

    base_p = Path(base)
    candidate = (base_p / sub_rel) if sub_rel else base_p
    try:
        resolved = Path(os.path.realpath(str(candidate)))
        root_real = Path(os.path.realpath(str(base_p)))
    except OSError as exc:
        raise FileServiceError("Invalid path.") from exc
    if root_real not in resolved.parents and resolved != root_real:
        raise FileServiceError("Path traversal outside home is forbidden.")
    return str(resolved)


def resolve(username: str, rel: str) -> str:
    """Resolve a virtual relative path (including domains/<domain>/...) to a safe host path."""
    clean = _sanitize_rel(rel)
    parts = clean.split("/") if clean else []
    if parts and parts[0] == "domains":
        if len(parts) == 1:
            raise FileServiceError("Cannot operate directly on the virtual domains root.")
        domain = parts[1]
        if domain not in _user_domains(username):
            raise FileServiceError("Access denied: domain does not belong to your account.")
        sub_rel = "/".join(parts[2:])
        return _join_and_guard(_domain_base(domain), sub_rel)
    return _join_and_guard(_home_base(username), clean)


def list_dir(username: str, rel: str = "") -> list[FileEntry]:
    clean = _sanitize_rel(rel)
    if clean == "domains":
        return [
            FileEntry(name=d, path=f"domains/{d}", is_dir=True, size=0, modified=0.0, mode="0755")
            for d in _user_domains(username)
        ]
    fo = get_fileops()
    entries: list[FileEntry] = []
    if clean == "":
        entries.append(FileEntry(name="domains", path="domains", is_dir=True, size=0, modified=0.0, mode="0755"))
    base = resolve(username, clean)
    if fo.is_dir(base):
        for e in fo.list_dir(base):
            if clean == "" and e.name == "domains":
                continue
            entries.append(e)
    return entries


def read_text(username: str, rel: str) -> str:
    path = resolve(username, rel)
    fo = get_fileops()
    if fo.is_dir(path):
        raise FileServiceError("Target is a directory.")
    if not fo.exists(path):
        raise FileServiceError("File not found.")
    return fo.read_file(path)[:MAX_READ_BYTES]


def write_text(username: str, rel: str, content: str) -> None:
    path = resolve(username, rel)
    get_fileops().write_file(path, content)


def write_binary(username: str, rel: str, data: bytes) -> None:
    if len(data) > MAX_UPLOAD_BYTES:
        raise FileServiceError("File exceeds maximum upload size (25 MB).")
    with database.connect() as conn:
        u = conn.execute("SELECT id FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
    if u:
        from .quotas import QuotaError, check_disk_quota
        try:
            check_disk_quota(int(u["id"]), extra_bytes=len(data))
        except QuotaError as exc:
            raise FileServiceError(str(exc)) from exc
    path = resolve(username, rel)
    get_fileops().write_bytes(path, data)


def read_binary(username: str, rel: str) -> bytes:
    path = resolve(username, rel)
    fo = get_fileops()
    if not fo.exists(path):
        raise FileServiceError("File not found.")
    if fo.is_dir(path):
        raise FileServiceError("Target is a directory.")
    return fo.read_bytes(path)


def mkdir(username: str, rel: str) -> None:
    path = resolve(username, rel)
    get_fileops().mkdir(path)


def delete(username: str, rel: str) -> None:
    path = resolve(username, rel)
    fo = get_fileops()
    if not fo.exists(path):
        raise FileServiceError("Path not found.")
    fo.delete(path)


def rename(username: str, rel_src: str, rel_dst: str) -> None:
    src = resolve(username, rel_src)
    dst = resolve(username, rel_dst)
    if not get_fileops().exists(src):
        raise FileServiceError("Source not found.")
    get_fileops().rename(src, dst)


def copy(username: str, rel_src: str, rel_dst: str) -> None:
    src = resolve(username, rel_src)
    dst = resolve(username, rel_dst)
    if not get_fileops().exists(src):
        raise FileServiceError("Source not found.")
    get_fileops().copy(src, dst)


def chmod(username: str, rel: str, mode_octal: str) -> None:
    mode_octal = (mode_octal or "").strip()
    if not _MODE_RE.match(mode_octal):
        raise FileServiceError("Invalid octal permissions (use e.g. 0644 or 0755).")
    path = resolve(username, rel)
    if not get_fileops().exists(path):
        raise FileServiceError("Path not found.")
    get_fileops().chmod(path, mode_octal)


def is_text(rel: str) -> bool:
    name = (rel or "").lower()
    base = name.rsplit("/", 1)[-1]
    return any(name.endswith(ext) for ext in TEXT_EXT) or base in {".htaccess", ".env", "makefile", "dockerfile"}


def is_image(rel: str) -> bool:
    name = (rel or "").lower()
    return any(name.endswith(ext) for ext in IMAGE_EXT)
