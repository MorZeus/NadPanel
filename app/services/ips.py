"""IP manager service: register server IPs and assign them to users.

Assignments are tracked in the panel DB (users.assigned_ip + server_ips).
Binding an IP to an nginx listen directive is a phase-2 concern; this service
keeps the inventory authoritative and enforces uniqueness/validity.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Optional

from .. import auth, database

_IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")


class IpServiceError(ValueError):
    """Raised for invalid IP operations."""


@dataclass
class IpRow:
    id: int
    ip: str
    note: str
    kind: str
    assigned_to: int
    created_at: float


def _validate_ip(ip: str) -> str:
    ip = (ip or "").strip()
    m = _IPV4_RE.match(ip)
    if not m:
        raise IpServiceError("IP نامعتبر است.")
    for part in m.groups():
        if int(part) > 255:
            raise IpServiceError("IP نامعتبر است.")
    return ip


def add_ip(ip: str, note: str = "", kind: str = "shared",
           actor: Optional[auth.Principal] = None) -> IpRow:
    ip = _validate_ip(ip)
    kind = (kind or "shared").strip().lower()
    if kind not in ("shared", "dedicated"):
        raise IpServiceError("نوع IP نامعتبر است.")
    now = time.time()
    with database.connect() as conn:
        try:
            cur = conn.execute(
                "INSERT INTO server_ips (ip, note, kind, assigned_to, created_at)"
                " VALUES (?, ?, ?, 0, ?)", (ip, (note or "")[:200], kind, now),
            )
            conn.commit()
            row_id = int(cur.lastrowid)
        except Exception as exc:  # noqa: BLE001
            if "UNIQUE" in str(exc):
                raise IpServiceError("این IP قبلاً ثبت شده است.") from exc
            raise
    if actor:
        auth.audit(actor.id, actor.username, "ip.add", f"ip={ip} kind={kind}")
    return get_ip(row_id)  # type: ignore[return-value]


def list_ips() -> list[IpRow]:
    with database.connect() as conn:
        rows = conn.execute("SELECT * FROM server_ips ORDER BY ip").fetchall()
    return [_to_row(r) for r in rows]


def get_ip(ip_id: int) -> Optional[IpRow]:
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM server_ips WHERE id = ?", (ip_id,)).fetchone()
    return _to_row(r) if r else None


def remove_ip(ip_id: int, actor: Optional[auth.Principal] = None) -> None:
    with database.connect() as conn:
        r = conn.execute("SELECT ip FROM server_ips WHERE id = ?", (ip_id,)).fetchone()
        if r is None:
            raise IpServiceError("IP یافت نشد.")
        ip = r["ip"]
        conn.execute("DELETE FROM server_ips WHERE id = ?", (ip_id,))
        # Clear any assignment pointing at this IP.
        conn.execute("UPDATE users SET assigned_ip = '' WHERE assigned_ip = ?", (ip,))
        conn.commit()
    if actor:
        auth.audit(actor.id, actor.username, "ip.delete", f"ip={ip}")


def assign_ip(user_id: int, ip: str, actor: Optional[auth.Principal] = None) -> None:
    """Assign a registered IP to a user (empty string clears the assignment)."""
    ip = (ip or "").strip()
    with database.connect() as conn:
        u = conn.execute("SELECT id FROM users WHERE id = ?", (user_id,)).fetchone()
        if u is None:
            raise IpServiceError("کاربر یافت نشد.")
        if ip:
            _validate_ip(ip)
            r = conn.execute("SELECT id FROM server_ips WHERE ip = ?", (ip,)).fetchone()
            if r is None:
                raise IpServiceError("این IP در فهرست سرور ثبت نشده است.")
        cur = conn.execute("UPDATE users SET assigned_ip = ? WHERE id = ?", (ip, user_id))
        conn.commit()
        if cur.rowcount == 0:
            raise IpServiceError("کاربر یافت نشد.")
    if actor:
        auth.audit(actor.id, actor.username, "ip.assign", f"user_id={user_id} ip={ip or '(cleared)'}")


def _to_row(r) -> IpRow:
    return IpRow(id=r["id"], ip=r["ip"], note=r["note"], kind=r["kind"],
                 assigned_to=r["assigned_to"], created_at=r["created_at"])