"""FTP account management service (pure-ftpd via PAM system accounts).

pure-ftpd on the target hosts runs with ``PAMAuthentication yes``, so an FTP
account is simply a Linux system account. The panel stores a mirror row in
``ftp_accounts`` and delegates the actual account to the sysops driver
(``create_user`` / ``delete_user`` / ``set_user_password``), keeping the same
rollback pattern used by the mail and mysql services.
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Optional

from .. import auth, database, security
from ..sysops import get_sysops


class FtpServiceError(ValueError):
    """Raised for invalid FTP account operations."""


@dataclass
class FtpRow:
    id: int
    user_id: int
    username: str
    created_at: float


def create_ftp_account(user_id: int, username: str, password: str = "",
                       actor: Optional[auth.Principal] = None) -> FtpRow:
    username = (username or "").strip().lower()
    if not security.is_valid_username(username):
        raise FtpServiceError("نام کاربری FTP نامعتبر است (حروف کوچک، digits، _ و -؛ شروع با حرف).")
    if not password:
        password = secrets.token_urlsafe(12)
    if len(password) < 8:
        raise FtpServiceError("رمز FTP باید حداقل ۸ کاراکتر باشد.")

    with database.connect() as conn:
        try:
            cur = conn.execute(
                "INSERT INTO ftp_accounts (user_id, username, password, created_at)"
                " VALUES (?, ?, ?, ?)",
                (user_id, username, password, time.time()),
            )
            conn.commit()
            row_id = int(cur.lastrowid)
        except Exception as exc:  # noqa: BLE001
            if "UNIQUE" in str(exc):
                raise FtpServiceError("این نام کاربری FTP قبلاً وجود دارد.") from exc
            raise

    try:
        # /usr/sbin/nologin: FTP-only account, no interactive shell needed
        # (pure-ftpd authenticates through PAM regardless of the login shell).
        get_sysops().create_user(username, password, shell="/usr/sbin/nologin")
    except Exception:
        with database.connect() as conn:
            conn.execute("DELETE FROM ftp_accounts WHERE id = ?", (row_id,))
            conn.commit()
        raise

    if actor:
        auth.audit(actor.id, actor.username, "ftp.create", f"username={username}")
    return get_ftp_account(row_id)  # type: ignore[return-value]


def list_ftp_accounts(user_id: Optional[int] = None) -> list[FtpRow]:
    with database.connect() as conn:
        if user_id is None:
            rows = conn.execute("SELECT * FROM ftp_accounts ORDER BY id").fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM ftp_accounts WHERE user_id = ? ORDER BY id", (user_id,)
            ).fetchall()
    return [_to_row(r) for r in rows]


def get_ftp_account(ftp_id: int) -> Optional[FtpRow]:
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM ftp_accounts WHERE id = ?", (ftp_id,)).fetchone()
    return _to_row(r) if r else None


def set_ftp_password(ftp_id: int, password: str, actor: Optional[auth.Principal] = None) -> None:
    if len(password or "") < 8:
        raise FtpServiceError("رمز FTP باید حداقل ۸ کاراکتر باشد.")
    with database.connect() as conn:
        r = conn.execute("SELECT username FROM ftp_accounts WHERE id = ?", (ftp_id,)).fetchone()
        if r is None:
            raise FtpServiceError("حساب FTP یافت نشد.")
        username = r["username"]
        conn.execute("UPDATE ftp_accounts SET password = ? WHERE id = ?", (password, ftp_id))
        conn.commit()

    try:
        get_sysops().set_user_password(username, password)
    except Exception:
        auth.audit(None, "system", "ftp.password_failed", f"username={username}")
        raise
    if actor:
        auth.audit(actor.id, actor.username, "ftp.password", f"username={username}")


def remove_ftp_account(ftp_id: int, actor: Optional[auth.Principal] = None) -> None:
    with database.connect() as conn:
        r = conn.execute("SELECT username FROM ftp_accounts WHERE id = ?", (ftp_id,)).fetchone()
        if r is None:
            raise FtpServiceError("حساب FTP یافت نشد.")
        username = r["username"]
        conn.execute("DELETE FROM ftp_accounts WHERE id = ?", (ftp_id,))
        conn.commit()

    try:
        get_sysops().delete_user(username)
    except Exception:
        auth.audit(None, "system", "ftp.remove_failed", f"username={username}")
    if actor:
        auth.audit(actor.id, actor.username, "ftp.delete", f"username={username}")


def _to_row(r) -> FtpRow:
    return FtpRow(id=r["id"], user_id=r["user_id"], username=r["username"], created_at=r["created_at"])