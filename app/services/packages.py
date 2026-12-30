"""Hosting package management service (quota templates)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .. import auth, database


class PackageServiceError(ValueError):
    """Raised for invalid package operations."""


@dataclass
class PackageRow:
    id: int
    name: str
    disk_quota: int
    max_domains: int
    max_mysql: int
    max_email: int
    is_default: bool
    max_users: int = 0
    bandwidth_mb: int = 0


def create_package(name: str, disk_quota: int = 0, max_domains: int = 0,
                   max_mysql: int = 0, max_email: int = 0, is_default: bool = False,
                   max_users: int = 0, bandwidth_mb: int = 0,
                   actor: Optional[auth.Principal] = None) -> PackageRow:
    name = (name or "").strip()
    if not name:
        raise PackageServiceError("نام پکیج نمی‌تواند خالی باشد.")
    with database.connect() as conn:
        try:
            cur = conn.execute(
                "INSERT INTO packages (name, disk_quota, max_domains, max_mysql, max_email,"
                " is_default, max_users, bandwidth_mb)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (name, disk_quota, max_domains, max_mysql, max_email,
                 1 if is_default else 0, max_users, bandwidth_mb),
            )
            conn.commit()
            pid = int(cur.lastrowid)
        except Exception as exc:  # noqa: BLE001
            if "UNIQUE" in str(exc):
                raise PackageServiceError("این نام پکیج وجود دارد.") from exc
            raise
    if actor:
        auth.audit(actor.id, actor.username, "package.create", f"name={name}")
    return get_package(pid)  # type: ignore[return-value]


def list_packages() -> list[PackageRow]:
    with database.connect() as conn:
        rows = conn.execute("SELECT * FROM packages ORDER BY is_default DESC, name").fetchall()
    return [_to_row(r) for r in rows]


def get_package(pid: int) -> Optional[PackageRow]:
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM packages WHERE id = ?", (pid,)).fetchone()
    return _to_row(r) if r else None


def update_package(pid: int, name: str, disk_quota: int = 0, max_domains: int = 0,
                   max_mysql: int = 0, max_email: int = 0, is_default: bool = False,
                   max_users: int = 0, bandwidth_mb: int = 0,
                   actor: Optional[auth.Principal] = None) -> PackageRow:
    name = (name or "").strip()
    if not name:
        raise PackageServiceError("نام پکیج نمی‌تواند خالی باشد.")
    with database.connect() as conn:
        try:
            cur = conn.execute(
                "UPDATE packages SET name = ?, disk_quota = ?, max_domains = ?, max_mysql = ?, "
                "max_email = ?, is_default = ?, max_users = ?, bandwidth_mb = ? WHERE id = ?",
                (name, disk_quota, max_domains, max_mysql, max_email,
                 1 if is_default else 0, max_users, bandwidth_mb, pid),
            )
            conn.commit()
            if cur.rowcount == 0:
                raise PackageServiceError("پکیج یافت نشد.")
        except Exception as exc:  # noqa: BLE001
            if "UNIQUE" in str(exc):
                raise PackageServiceError("این نام پکیج وجود دارد.") from exc
            raise
    if actor:
        auth.audit(actor.id, actor.username, "package.update", f"id={pid} name={name}")
    return get_package(pid)  # type: ignore[return-value]


def remove_package(pid: int, actor: Optional[auth.Principal] = None) -> None:
    with database.connect() as conn:
        cur = conn.execute("DELETE FROM packages WHERE id = ?", (pid,))
        conn.commit()
        if cur.rowcount == 0:
            raise PackageServiceError("پکیج یافت نشد.")
    if actor:
        auth.audit(actor.id, actor.username, "package.delete", f"id={pid}")


def _to_row(r) -> PackageRow:
    keys = r.keys()
    return PackageRow(id=r["id"], name=r["name"], disk_quota=r["disk_quota"],
                      max_domains=r["max_domains"], max_mysql=r["max_mysql"],
                      max_email=r["max_email"], is_default=bool(r["is_default"]),
                      max_users=r["max_users"] if "max_users" in keys else 0,
                      bandwidth_mb=r["bandwidth_mb"] if "bandwidth_mb" in keys else 0)