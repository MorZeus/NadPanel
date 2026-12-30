"""Reseller-level account management (DirectAdmin-style hierarchy).

A reseller manages a scoped set of end users (users.parent_id = reseller.id):
create / suspend / unsuspend / password / delete / impersonate — all bounded
by the reseller's package quota (max_users). Admin keeps global scope via the
existing /admin/users routes.

Suspension is two-fold:
  * panel level: users.active = 0 → login rejected, sessions invalidated;
  * web level:   every domain of the user gets a 503 suspend vhost installed;
                 unsuspend re-renders the real vhost from the domains table.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

from .. import auth, database, security
from ..services import users as user_service
from ..services.users import UserServiceError, VALID_ROLES
from ..sysops import get_sysops
from ..sysops.nginx_conf import VhostSpec, render_vhost, render_suspend_vhost


class ResellerServiceError(ValueError):
    """Raised for invalid reseller operations."""


@dataclass
class ManagedUser:
    id: int
    username: str
    role: str
    email: str
    active: bool
    assigned_ip: str
    created_at: float


def list_managed(reseller_id: int) -> list[ManagedUser]:
    with database.connect() as conn:
        rows = conn.execute(
            "SELECT id, username, role, email, active, assigned_ip, created_at"
            " FROM users WHERE parent_id = ? ORDER BY id", (reseller_id,),
        ).fetchall()
    return [ManagedUser(id=r["id"], username=r["username"], role=r["role"],
                        email=r["email"], active=bool(r["active"]),
                        assigned_ip=r["assigned_ip"] or "", created_at=r["created_at"])
            for r in rows]


def _check_child(reseller_id: int, user_id: int) -> None:
    """Tenant isolation: the user must belong to this reseller."""
    with database.connect() as conn:
        r = conn.execute("SELECT id FROM users WHERE id = ? AND parent_id = ?",
                         (user_id, reseller_id)).fetchone()
    if r is None:
        raise ResellerServiceError("کاربر مورد نظر در محدوده شما نیست.")


def _check_user_quota(reseller_id: int) -> None:
    """Enforce the reseller package max_users (0 = unlimited)."""
    with database.connect() as conn:
        r = conn.execute(
            "SELECT p.max_users FROM users u LEFT JOIN packages p ON p.id = u.package_id"
            " WHERE u.id = ?", (reseller_id,),
        ).fetchone()
        max_users = r["max_users"] if r else 0
        if max_users:
            count = conn.execute(
                "SELECT COUNT(*) AS c FROM users WHERE parent_id = ?", (reseller_id,)
            ).fetchone()["c"]
            if count >= max_users:
                raise ResellerServiceError(
                    f"سهمیه کاربران پکیج تکمیل است (حداکثر {max_users} کاربر).")


def create_child(reseller_id: int, username: str, password: str,
                 actor: Optional[auth.Principal] = None) -> int:
    _check_user_quota(reseller_id)
    username = (username or "").strip().lower()
    if not security.is_valid_username(username):
        raise ResellerServiceError("نام کاربری نامعتبر است.")
    if not password or len(password) < 8:
        raise ResellerServiceError("رمز عبور باید حداقل ۸ کاراکتر باشد.")
    user_id = user_service.create_user(username, password, role="user", email="",
                                        actor=actor)
    with database.connect() as conn:
        conn.execute("UPDATE users SET parent_id = ? WHERE id = ?", (reseller_id, user_id))
        conn.commit()
    auth.audit(reseller_id, "reseller", "reseller.user.create", f"child_id={user_id} name={username}")
    return user_id


def set_child_active(reseller_id: int, user_id: int, active: bool,
                     actor: Optional[auth.Principal] = None) -> None:
    _check_child(reseller_id, user_id)
    user_service.set_active(user_id, active, actor=actor)
    # Web-level suspension: swap the user's vhosts to/from the suspend page.
    _apply_suspension(user_id, suspend=not active)
    auth.audit(reseller_id, "reseller", "reseller.user.active",
               f"child_id={user_id} active={int(active)}")


def set_child_password(reseller_id: int, user_id: int, password: str,
                       actor: Optional[auth.Principal] = None) -> None:
    _check_child(reseller_id, user_id)
    user_service.set_password(user_id, password, actor=actor)


def delete_child(reseller_id: int, user_id: int, actor: Optional[auth.Principal] = None) -> None:
    _check_child(reseller_id, user_id)
    user_service.delete_user(user_id, actor=actor)
    auth.audit(reseller_id, "reseller", "reseller.user.delete", f"child_id={user_id}")


def _apply_suspension(user_id: int, suspend: bool) -> None:
    """Install or restore nginx vhosts for all domains of a user."""
    ops = get_sysops()
    with database.connect() as conn:
        rows = conn.execute(
            "SELECT domain, docroot, php_version, ssl_mode FROM domains WHERE user_id = ?",
            (user_id,),
        ).fetchall()
    for r in rows:
        domain = r["domain"]
        try:
            if suspend:
                ops.write_vhost(domain, render_suspend_vhost(domain))
            else:
                docroot = r["docroot"] or ops.ensure_webroot(domain)
                spec = VhostSpec(domain=domain, docroot=docroot,
                                 php_version=r["php_version"] or "8.1",
                                 ssl_mode=r["ssl_mode"] or "none")
                ops.write_vhost(domain, render_vhost(spec))
            ops.reload_webserver()
        except Exception:
            auth.audit(None, "system", "reseller.suspend_vhost_failed", f"domain={domain}")


def can_impersonate(actor: auth.Principal, target_user_id: int) -> bool:
    """Admin may impersonate anyone; reseller only their own children."""
    if actor.is_admin:
        return True
    if actor.is_reseller:
        with database.connect() as conn:
            r = conn.execute("SELECT id FROM users WHERE id = ? AND parent_id = ?",
                             (target_user_id, actor.id)).fetchone()
        return r is not None
    return False