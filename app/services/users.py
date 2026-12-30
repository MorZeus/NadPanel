"""User management service: create / list / update / delete panel accounts.

All input is validated here (usernames, roles, emails) before touching the
database. Every privileged mutation is written to the audit log.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

from .. import auth, database, security

VALID_ROLES = ("admin", "reseller", "user")


@dataclass
class UserRow:
    id: int
    username: str
    role: str
    email: str
    active: bool
    created_at: float
    package_id: Optional[int] = None


class UserServiceError(ValueError):
    """Raised for invalid or conflicting user operations."""


def _validate_username(username: str) -> str:
    username = (username or "").strip().lower()
    if not security.is_valid_username(username):
        raise UserServiceError(
            "نام کاربری نامعتبر است (فقط حروف کوچک انگلیسی، رقم، - و _؛ شروع با حرف)."
        )
    return username


def create_user(
    username: str,
    password: str,
    role: str = "user",
    email: str = "",
    package_id: Optional[int] = None,
    actor: Optional[auth.Principal] = None,
) -> int:
    """Create a new panel user. Returns the new user id."""
    username = _validate_username(username)
    role = (role or "user").strip().lower()
    if role not in VALID_ROLES:
        raise UserServiceError("نقش نامعتبر است.")
    if not password or len(password) < 8:
        raise UserServiceError("رمز عبور باید حداقل ۸ کاراکتر باشد.")
    if email and not security.is_valid_email(email):
        raise UserServiceError("ایمیل نامعتبر است.")

    password_hash = security.hash_password(password)
    now = time.time()
    try:
        with database.connect() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, password_hash, role, email, active, package_id, created_at)"
                " VALUES (?, ?, ?, ?, 1, ?, ?)",
                (username, password_hash, role, email, package_id, now),
            )
            conn.commit()
            user_id = int(cur.lastrowid)
    except Exception as exc:  # noqa: BLE001
        if "UNIQUE" in str(exc):
            raise UserServiceError("این نام کاربری قبلاً وجود دارد.") from exc
        raise

    if actor:
        auth.audit(actor.id, actor.username, "user.create", f"target={username} role={role}")
    auth.audit(None, username, "user.created", f"by={actor.username if actor else 'system'}")
    return user_id


def list_users() -> list[UserRow]:
    with database.connect() as conn:
        rows = conn.execute(
            "SELECT id, username, role, email, active, package_id, created_at FROM users ORDER BY id"
        ).fetchall()
    return [_row_to_user(r) for r in rows]


def get_user(user_id: int) -> Optional[UserRow]:
    with database.connect() as conn:
        r = conn.execute(
            "SELECT id, username, role, email, active, package_id, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    return _row_to_user(r) if r else None


def _row_to_user(r) -> UserRow:
    pkg = r["package_id"] if "package_id" in r.keys() else None
    return UserRow(
        id=r["id"], username=r["username"], role=r["role"],
        email=r["email"], active=bool(r["active"]), created_at=r["created_at"],
        package_id=int(pkg) if pkg is not None else None,
    )


def set_password(user_id: int, new_password: str, actor: Optional[auth.Principal] = None) -> None:
    if not new_password or len(new_password) < 8:
        raise UserServiceError("رمز عبور باید حداقل ۸ کاراکتر باشد.")
    with database.connect() as conn:
        cur = conn.execute(
            "UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = 0 WHERE id = ?",
            (security.hash_password(new_password), user_id),
        )
        conn.commit()
        if cur.rowcount == 0:
            raise UserServiceError("کاربر یافت نشد.")
    if actor:
        auth.audit(actor.id, actor.username, "user.set_password", f"target_id={user_id}")


def set_active(user_id: int, active: bool, actor: Optional[auth.Principal] = None) -> None:
    with database.connect() as conn:
        cur = conn.execute("UPDATE users SET active = ? WHERE id = ?", (1 if active else 0, user_id))
        conn.commit()
        if cur.rowcount == 0:
            raise UserServiceError("کاربر یافت نشد.")
    if actor:
        auth.audit(actor.id, actor.username, "user.set_active", f"target_id={user_id} active={active}")


def set_role(user_id: int, role: str, actor: Optional[auth.Principal] = None) -> None:
    role = (role or "").strip().lower()
    if role not in VALID_ROLES:
        raise UserServiceError("نقش نامعتبر است.")
    with database.connect() as conn:
        cur = conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
        conn.commit()
        if cur.rowcount == 0:
            raise UserServiceError("کاربر یافت نشد.")
    if actor:
        auth.audit(actor.id, actor.username, "user.set_role", f"target_id={user_id} role={role}")


def delete_user(user_id: int, actor: Optional[auth.Principal] = None) -> None:
    # Prevent deleting the last active admin (lockout protection).
    with database.connect() as conn:
        target = conn.execute("SELECT role FROM users WHERE id = ?", (user_id,)).fetchone()
        if target is None:
            raise UserServiceError("کاربر یافت نشد.")
        if target["role"] == "admin":
            admins = conn.execute(
                "SELECT COUNT(*) AS c FROM users WHERE role='admin' AND active=1"
            ).fetchone()["c"]
            if admins <= 1:
                raise UserServiceError("نمی‌توان آخرین ادمین را حذف کرد.")
        conn.execute("UPDATE users SET parent_id = NULL WHERE parent_id = ?", (user_id,))
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
    if actor:
        auth.audit(actor.id, actor.username, "user.delete", f"target_id={user_id}")
