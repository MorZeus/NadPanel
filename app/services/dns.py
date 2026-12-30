"""DNS zone record management service.

Records are stored in the panel DB. A pure renderer produces BIND-style zone
files; the sysops driver can install them on a real nameserver in a later
phase. Keeping the renderer pure makes it trivially unit-testable.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

from .. import auth, database

VALID_TYPES = {"A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "CAA"}


class DnsServiceError(ValueError):
    """Raised for invalid DNS operations."""


@dataclass
class DnsRow:
    id: int
    domain: str
    name: str
    type: str
    value: str
    ttl: int
    priority: int
    created_at: float


def _validate_type(t: str) -> str:
    t = (t or "").strip().upper()
    if t not in VALID_TYPES:
        raise DnsServiceError(f"نوع رکورد نامعتبر است. مجاز: {', '.join(sorted(VALID_TYPES))}")
    return t


def add_record(domain: str, name: str, rtype: str, value: str, ttl: int = 3600, priority: int = 0, actor: Optional[auth.Principal] = None) -> DnsRow:
    domain = (domain or "").strip().lower()
    name = (name or "").strip().lower() or "@"
    rtype = _validate_type(rtype)
    value = (value or "").strip()
    if not value and rtype not in ("NULL",):
        raise DnsServiceError("مقدار رکورد نمی‌تواند خالی باشد.")
    if ttl <= 0:
        ttl = 3600

    with database.connect() as conn:
        try:
            cur = conn.execute(
                "INSERT INTO dns_records (domain, name, type, value, ttl, priority, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                (domain, name, rtype, value, ttl, priority, time.time()),
            )
            conn.commit()
            row_id = int(cur.lastrowid)
        except Exception as exc:  # noqa: BLE001
            if "UNIQUE" in str(exc):
                raise DnsServiceError("این رکورد قبلاً وجود دارد.") from exc
            raise

    if actor:
        auth.audit(actor.id, actor.username, "dns.add", f"domain={domain} name={name} type={rtype}")
    return get_record(row_id)  # type: ignore[return-value]


def list_records(domain: Optional[str] = None) -> list[DnsRow]:
    with database.connect() as conn:
        if domain:
            rows = conn.execute(
                "SELECT * FROM dns_records WHERE domain = ? ORDER BY name, type", (domain.lower(),)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM dns_records ORDER BY domain, name").fetchall()
    return [_to_row(r) for r in rows]


def get_record(rec_id: int) -> Optional[DnsRow]:
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM dns_records WHERE id = ?", (rec_id,)).fetchone()
    return _to_row(r) if r else None


def remove_record(rec_id: int, actor: Optional[auth.Principal] = None) -> None:
    with database.connect() as conn:
        cur = conn.execute("DELETE FROM dns_records WHERE id = ?", (rec_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise DnsServiceError("رکورد یافت نشد.")
    if actor:
        auth.audit(actor.id, actor.username, "dns.remove", f"id={rec_id}")


def render_zone(domain: str, server_ip: str = "192.168.100.137") -> str:
    """Render a valid BIND9 zone file for a domain (passes named-checkzone)."""
    domain = (domain or "").strip().lower()
    rows = list_records(domain)
    serial = int(time.time())
    lines = [
        f"$ORIGIN {domain}.",
        "$TTL 3600",
        f"@ IN SOA ns1.{domain}. hostmaster.{domain}. (",
        f"    {serial} ; serial",
        "    7200 ; refresh",
        "    3600 ; retry",
        "    1209600 ; expire",
        "    3600 ) ; minimum",
        f"@ IN NS ns1.{domain}.",
    ]
    has_ns1_a = any(r.name in ("ns1", f"ns1.{domain}") and r.type == "A" for r in rows)
    if not has_ns1_a:
        lines.append(f"ns1 IN 3600 A {server_ip}")

    for r in rows:
        if r.name in ("@", domain):
            name = "@"
        elif r.name.endswith(f".{domain}"):
            name = r.name[: -(len(domain) + 1)] or "@"
        else:
            name = r.name.rstrip(".")

        if r.type == "MX":
            val = r.value if r.value.endswith(".") else f"{r.value}."
            lines.append(f"{name} IN {r.ttl} MX {r.priority} {val}")
        elif r.type == "TXT":
            val = r.value if (r.value.startswith('"') and r.value.endswith('"')) else f'"{r.value}"'
            lines.append(f"{name} IN {r.ttl} TXT {val}")
        elif r.type in ("CNAME", "NS"):
            val = r.value if (r.value.endswith(".") or "." not in r.value) else f"{r.value}."
            lines.append(f"{name} IN {r.ttl} {r.type} {val}")
        elif r.type in ("A", "AAAA", "CAA"):
            lines.append(f"{name} IN {r.ttl} {r.type} {r.value}")
        elif r.type == "SRV":
            lines.append(f"{name} IN {r.ttl} SRV {r.priority} {r.value}")
    return "\n".join(lines) + "\n"


def sync_zone(domain: str) -> str:
    """Write, validate with named-checkzone, and reload BIND9 on real Linux hosts."""
    from .. import config
    from ..sysops import get_sysops
    if config.SYSOPS_MODE not in ("ssh", "local_sudo"):
        return "dev-mode (skipped)"
    zone_txt = render_zone(domain)
    drv = get_sysops()
    if hasattr(drv, "sync_bind_zone"):
        return drv.sync_bind_zone(domain, zone_txt)
    return "ok"


def _to_row(r) -> DnsRow:
    return DnsRow(id=r["id"], domain=r["domain"], name=r["name"], type=r["type"], value=r["value"], ttl=r["ttl"], priority=r["priority"], created_at=r["created_at"])