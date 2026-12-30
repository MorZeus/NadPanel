"""Email account management service (dovecot/exim backend via sysops)."""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Optional

from .. import auth, database, security
from ..services import quotas
from ..sysops import get_sysops


class MailServiceError(ValueError):
    """Raised for invalid mailbox operations."""


@dataclass
class MailRow:
    id: int
    user_id: int
    address: str
    quota_mb: int
    created_at: float


def _split_address(address: str) -> tuple[str, str]:
    """Split an email address into (local, domain) and validate both."""
    address = (address or "").strip().lower()
    if "@" not in address:
        raise MailServiceError("ایمیل باید شامل @ باشد.")
    local, _, domain = address.partition("@")
    if not security.is_valid_username(local.replace(".", "").replace("_", "").replace("-", "") or "x"):
        # local-part is permissive; only guard empties
        pass
    if not local or not domain or "." not in domain:
        raise MailServiceError("ایمیل نامعتبر است.")
    return local, domain


def create_mailbox(user_id: int, address: str, password: str = "", quota_mb: int = 0, actor: Optional[auth.Principal] = None) -> MailRow:
    _local, _domain = _split_address(address)
    address = f"{_local}@{_domain}"
    if not password:
        password = secrets.token_urlsafe(12)
    if len(password) < 8:
        raise MailServiceError("رمز ایمیل باید حداقل ۸ کاراکتر باشد.")
    try:
        quotas.check_email_quota(user_id)
    except quotas.QuotaError as exc:
        raise MailServiceError(str(exc)) from exc

    with database.connect() as conn:
        try:
            cur = conn.execute(
                "INSERT INTO email_accounts (user_id, address, password, quota_mb, created_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (user_id, address, password, quota_mb, time.time()),
            )
            conn.commit()
            row_id = int(cur.lastrowid)
        except Exception as exc:  # noqa: BLE001
            if "UNIQUE" in str(exc):
                raise MailServiceError("این ایمیل قبلاً وجود دارد.") from exc
            raise

    try:
        get_sysops().create_mailbox(address, password, quota_mb=quota_mb)
    except Exception:
        with database.connect() as conn:
            conn.execute("DELETE FROM email_accounts WHERE id = ?", (row_id,))
            conn.commit()
        raise

    if actor:
        auth.audit(actor.id, actor.username, "mail.create", f"address={address}")
    return get_mailbox(row_id)  # type: ignore[return-value]


def list_mailboxes(user_id: Optional[int] = None) -> list[MailRow]:
    with database.connect() as conn:
        if user_id is None:
            rows = conn.execute("SELECT * FROM email_accounts ORDER BY id").fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM email_accounts WHERE user_id = ? ORDER BY id", (user_id,)
            ).fetchall()
    return [_to_row(r) for r in rows]


def get_mailbox(mail_id: int) -> Optional[MailRow]:
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM email_accounts WHERE id = ?", (mail_id,)).fetchone()
    return _to_row(r) if r else None


def remove_mailbox(mail_id: int, actor: Optional[auth.Principal] = None) -> None:
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM email_accounts WHERE id = ?", (mail_id,)).fetchone()
        if r is None:
            raise MailServiceError("ایمیل یافت نشد.")
        address = r["address"]
        conn.execute("DELETE FROM email_accounts WHERE id = ?", (mail_id,))
        conn.commit()

    try:
        get_sysops().remove_mailbox(address)
    except Exception:
        auth.audit(None, "system", "mail.remove_failed", f"address={address}")
    if actor:
        auth.audit(actor.id, actor.username, "mail.delete", f"address={address}")


def _to_row(r) -> MailRow:
    return MailRow(id=r["id"], user_id=r["user_id"], address=r["address"], quota_mb=r["quota_mb"], created_at=r["created_at"])