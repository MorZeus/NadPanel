"""Domain management service: add / list / delete hosted domains.

Coordinates three layers:
  1. panel DB (domains table)
  2. sysops driver (webroot, vhost file, reload)
  3. nginx config generation (app.sysops.nginx_conf)
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

from .. import auth, config, database, security
from ..services import quotas
from ..sysops import get_sysops
from ..sysops.nginx_conf import VhostSpec, render_vhost


class DomainServiceError(ValueError):
    """Raised for invalid domain operations."""


@dataclass
class DomainRow:
    id: int
    user_id: int
    domain: str
    docroot: str
    php_version: str
    ssl_mode: str
    created_at: float


def _validate_domain(domain: str) -> str:
    domain = (domain or "").strip().lower()
    if not security.is_valid_domain(domain):
        raise DomainServiceError("نام دامنه نامعتبر است.")
    return domain


def add_domain(user_id: int, domain: str, php_version: str = "8.1", actor: Optional[auth.Principal] = None) -> DomainRow:
    domain = _validate_domain(domain)
    if php_version not in ("8.1", "8.3"):
        raise DomainServiceError("نسخه PHP نامعتبر است.")
    try:
        quotas.check_domain_quota(user_id)
    except quotas.QuotaError as exc:
        raise DomainServiceError(str(exc)) from exc

    with database.connect() as conn:
        try:
            cur = conn.execute(
                "INSERT INTO domains (user_id, domain, docroot, php_version, ssl_mode, created_at)"
                " VALUES (?, ?, '', ?, 'none', ?)",
                (user_id, domain, php_version, time.time()),
            )
            conn.commit()
            row_id = int(cur.lastrowid)
        except Exception as exc:  # noqa: BLE001
            if "UNIQUE" in str(exc):
                raise DomainServiceError("این دامنه قبلاً برای این کاربر ثبت شده است.") from exc
            raise

    # Provision on the OS layer. Roll back the DB row if provisioning fails.
    ops = get_sysops()
    try:
        docroot = ops.ensure_webroot(domain)
        spec = VhostSpec(domain=domain, docroot=docroot, php_version=php_version)
        ops.write_vhost(domain, render_vhost(spec))
        ops.reload_webserver()
        with database.connect() as conn:
            conn.execute("UPDATE domains SET docroot = ? WHERE id = ?", (docroot, row_id))
            conn.commit()
    except Exception:
        with database.connect() as conn:
            conn.execute("DELETE FROM domains WHERE id = ?", (row_id,))
            conn.commit()
        raise

    if actor:
        auth.audit(actor.id, actor.username, "domain.create", f"domain={domain} user_id={user_id}")
    return get_domain(row_id)  # type: ignore[return-value]


def list_domains(user_id: Optional[int] = None) -> list[DomainRow]:
    with database.connect() as conn:
        if user_id is None:
            rows = conn.execute("SELECT * FROM domains ORDER BY id").fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM domains WHERE user_id = ? ORDER BY id", (user_id,)
            ).fetchall()
    return [_row_to_dataclass(r) for r in rows]


def get_domain(domain_id: int) -> Optional[DomainRow]:
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM domains WHERE id = ?", (domain_id,)).fetchone()
    return _row_to_dataclass(r) if r else None


def remove_domain(domain_id: int, actor: Optional[auth.Principal] = None) -> None:
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM domains WHERE id = ?", (domain_id,)).fetchone()
        if r is None:
            raise DomainServiceError("دامنه یافت نشد.")
        conn.execute("DELETE FROM domains WHERE id = ?", (domain_id,))
        conn.commit()
        domain = r["domain"]

    ops = get_sysops()
    try:
        ops.remove_vhost(domain)
        ops.remove_certs(domain)
        ops.remove_webroot(domain)
        ops.reload_webserver()
    except Exception:
        # Best effort: DB row is already gone; log for admin review.
        auth.audit(None, "system", "domain.remove_failed", f"domain={domain} id={domain_id}")
    if actor:
        auth.audit(actor.id, actor.username, "domain.delete", f"domain={domain}")


def set_ssl_mode(domain_id: int, ssl_mode: str, actor: Optional[auth.Principal] = None,
                  email: str = "") -> None:
    """Switch a domain's SSL mode and regenerate its vhost accordingly.

    Modes: none | self (self-signed) | le (Let's Encrypt) | custom.
    The OS-layer certificate is issued/removed BEFORE the vhost is rewritten,
    so nginx -t inside write_vhost always sees existing cert files.
    """
    ssl_mode = (ssl_mode or "").strip().lower()
    if ssl_mode not in ("none", "self", "le", "custom"):
        raise DomainServiceError("حالت SSL نامعتبر است.")
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM domains WHERE id = ?", (domain_id,)).fetchone()
        if r is None:
            raise DomainServiceError("دامنه یافت نشد.")
        domain = r["domain"]
        docroot = r["docroot"]
        php_version = r["php_version"]
        owner_id = r["user_id"]

    if ssl_mode == "le" and not (email or "").strip():
        with database.connect() as conn:
            u = conn.execute("SELECT email FROM users WHERE id = ?", (owner_id,)).fetchone()
            email = (u["email"] if u and u["email"] and "@" in u["email"] else f"admin@{domain}")

    ops = get_sysops()
    if ssl_mode == "none":
        ops.remove_certs(domain)
    elif ssl_mode == "self":
        ops.issue_selfsigned_cert(domain)
    elif ssl_mode == "le":
        ops.issue_letsencrypt_cert(domain, email)
    # custom: cert/key paths are supplied out-of-band; vhost renders only when
    # spec carries them (see nginx_conf), so we just mark the mode.

    if not docroot:
        docroot = ops.ensure_webroot(domain)
        with database.connect() as conn:
            conn.execute("UPDATE domains SET docroot = ? WHERE id = ?", (docroot, domain_id))
            conn.commit()
    spec = VhostSpec(domain=domain, docroot=docroot, php_version=php_version,
                     ssl_mode=ssl_mode if ssl_mode != "none" else "none")
    ops.write_vhost(domain, render_vhost(spec))
    ops.reload_webserver()

    with database.connect() as conn:
        conn.execute("UPDATE domains SET ssl_mode = ? WHERE id = ?", (ssl_mode, domain_id))
        conn.commit()
    if actor:
        auth.audit(actor.id, actor.username, "domain.set_ssl", f"id={domain_id} mode={ssl_mode}")


def _row_to_dataclass(r) -> DomainRow:
    return DomainRow(
        id=r["id"], user_id=r["user_id"], domain=r["domain"], docroot=r["docroot"],
        php_version=r["php_version"], ssl_mode=r["ssl_mode"], created_at=r["created_at"],
    )