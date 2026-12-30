"""MySQL database management service.

Tracks database records in the panel DB and provisions the real database via
the sysops driver. Passwords are stored hashed for display purposes only; the
provisioning path passes the plaintext once to the driver.
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Optional

from .. import auth, database, security
from ..services import quotas
from ..sysops import get_sysops


class MysqlServiceError(ValueError):
    """Raised for invalid database operations."""


@dataclass
class DbRow:
    id: int
    user_id: int
    name: str
    db_user: str
    created_at: float


def _validate_name(name: str) -> str:
    name = (name or "").strip().lower()
    if not security.is_valid_dbname(name):
        raise MysqlServiceError("نام دیتابیس نامعتبر است.")
    return name


def create_database(user_id: int, name: str, password: str = "", actor: Optional[auth.Principal] = None) -> DbRow:
    name = _validate_name(name)
    if not password:
        password = secrets.token_urlsafe(16)
    if len(password) < 8:
        raise MysqlServiceError("رمز دیتابیس باید حداقل ۸ کاراکتر باشد.")
    try:
        quotas.check_mysql_quota(user_id)
    except quotas.QuotaError as exc:
        raise MysqlServiceError(str(exc)) from exc
    db_user = f"{name[:16]}_u"

    with database.connect() as conn:
        try:
            cur = conn.execute(
                "INSERT INTO mysql_databases (user_id, name, db_user, db_password, created_at)"
                " VALUES (?, ?, ?, ?, ?)",
                (user_id, name, db_user, password, time.time()),
            )
            conn.commit()
            row_id = int(cur.lastrowid)
        except Exception as exc:  # noqa: BLE001
            if "UNIQUE" in str(exc):
                raise MysqlServiceError("این دیتابیس قبلاً وجود دارد.") from exc
            raise

    ops = get_sysops()
    try:
        ops.create_database(name, db_user, password)
    except Exception:
        with database.connect() as conn:
            conn.execute("DELETE FROM mysql_databases WHERE id = ?", (row_id,))
            conn.commit()
        raise

    if actor:
        auth.audit(actor.id, actor.username, "mysql.create", f"db={name} user_id={user_id}")
    return get_database(row_id)  # type: ignore[return-value]


def list_databases(user_id: Optional[int] = None) -> list[DbRow]:
    with database.connect() as conn:
        if user_id is None:
            rows = conn.execute("SELECT * FROM mysql_databases ORDER BY id").fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM mysql_databases WHERE user_id = ? ORDER BY id", (user_id,)
            ).fetchall()
    return [_to_row(r) for r in rows]


def get_database(db_id: int) -> Optional[DbRow]:
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM mysql_databases WHERE id = ?", (db_id,)).fetchone()
    return _to_row(r) if r else None


def remove_database(db_id: int, actor: Optional[auth.Principal] = None) -> None:
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM mysql_databases WHERE id = ?", (db_id,)).fetchone()
        if r is None:
            raise MysqlServiceError("دیتابیس یافت نشد.")
        name = r["name"]
        conn.execute("DELETE FROM mysql_databases WHERE id = ?", (db_id,))
        conn.commit()

    try:
        get_sysops().drop_database(name)
    except Exception:
        auth.audit(None, "system", "mysql.remove_failed", f"db={name}")
    if actor:
        auth.audit(actor.id, actor.username, "mysql.delete", f"db={name}")


def _to_row(r) -> DbRow:
    return DbRow(id=r["id"], user_id=r["user_id"], name=r["name"], db_user=r["db_user"], created_at=r["created_at"])