"""Package quota enforcement.

A user may have a package assigned (users.package_id). If unset, the default
package (is_default=1) applies; if there is none, limits are unlimited (0).
All limits: 0 = unlimited. Enforcement happens BEFORE the panel DB row is
inserted, so rejected creations never leave orphan state.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .. import database


class QuotaError(ValueError):
    """Raised when a creation would exceed the user's package quota."""


@dataclass
class Limits:
    max_domains: int = 0     # 0 = unlimited
    max_mysql: int = 0
    max_email: int = 0
    disk_quota: int = 0      # MB, 0 = unlimited


def get_limits(user_id: int) -> Limits:
    with database.connect() as conn:
        r = conn.execute(
            "SELECT p.max_domains, p.max_mysql, p.max_email, p.disk_quota"
            " FROM users u LEFT JOIN packages p ON p.id = u.package_id"
            " WHERE u.id = ?", (user_id,),
        ).fetchone()
    if r is None:
        return Limits()
    if r["max_domains"] or r["max_mysql"] or r["max_email"] or r["disk_quota"]:
        return Limits(max_domains=r["max_domains"], max_mysql=r["max_mysql"],
                      max_email=r["max_email"], disk_quota=r["disk_quota"])
    # No package assigned (or all-zero package): fall back to the default one.
    with database.connect() as conn:
        d = conn.execute(
            "SELECT max_domains, max_mysql, max_email, disk_quota"
            " FROM packages WHERE is_default = 1 LIMIT 1"
        ).fetchone()
    if d is None:
        return Limits()
    return Limits(max_domains=d["max_domains"], max_mysql=d["max_mysql"],
                  max_email=d["max_email"], disk_quota=d["disk_quota"])


def _count(table: str, user_id: int) -> int:
    with database.connect() as conn:
        r = conn.execute(f"SELECT COUNT(*) AS c FROM {table} WHERE user_id = ?", (user_id,)).fetchone()
    return int(r["c"])


def check_domain_quota(user_id: int) -> None:
    lim = get_limits(user_id)
    if lim.max_domains and _count("domains", user_id) >= lim.max_domains:
        raise QuotaError(f"سهمیه دامنه تکمیل است (حداکثر {lim.max_domains} دامنه).")


def check_mysql_quota(user_id: int) -> None:
    lim = get_limits(user_id)
    if lim.max_mysql and _count("mysql_databases", user_id) >= lim.max_mysql:
        raise QuotaError(f"سهمیه دیتابیس تکمیل است (حداکثر {lim.max_mysql} دیتابیس).")


def check_email_quota(user_id: int) -> None:
    lim = get_limits(user_id)
    if lim.max_email and _count("email_accounts", user_id) >= lim.max_email:
        raise QuotaError(f"سهمیه ایمیل تکمیل است (حداکثر {lim.max_email} ایمیل).")


def get_real_usage(user_id: int) -> dict[str, float]:
    """Compute real disk_mb and bandwidth_mb for a user from the OS."""
    import shlex
    from .. import config
    from ..sysops import get_sysops

    with database.connect() as conn:
        u = conn.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
        doms = [r["domain"] for r in conn.execute("SELECT domain FROM domains WHERE user_id = ?", (user_id,)).fetchall()]
    if not u:
        return {"disk_mb": 0.0, "bandwidth_mb": 0.0}
    if config.SYSOPS_MODE not in ("ssh", "local_sudo"):
        return {"disk_mb": 0.0, "bandwidth_mb": 0.0}

    drv = get_sysops()
    disk_bytes = 0
    bw_bytes = 0
    paths = [f"/var/www/{d}" for d in doms] + [f"/home/{u['username']}"]
    qpaths = " ".join(shlex.quote(p) for p in paths)
    try:
        _, out, _ = drv._exec(f"du -sb {qpaths} 2>/dev/null | awk '{{s+=$1}} END {{print s+0}}'", sudo=True, check=False)
        disk_bytes = int((out or "0").strip() or 0)
    except Exception:
        disk_bytes = 0

    if doms:
        logs = " ".join(shlex.quote(f"/var/log/nginx/{d}.access.log") for d in doms)
        try:
            _, out, _ = drv._exec(f"awk '{{s+=$10}} END {{print s+0}}' {logs} 2>/dev/null || echo 0", sudo=True, check=False)
            bw_bytes = int(float((out or "0").strip() or 0))
        except Exception:
            bw_bytes = 0

    return {
        "disk_mb": round(disk_bytes / (1024 * 1024), 2),
        "bandwidth_mb": round(bw_bytes / (1024 * 1024), 2),
    }


def check_disk_quota(user_id: int, extra_bytes: int = 0) -> None:
    lim = get_limits(user_id)
    if not lim.disk_quota:
        return
    used_mb = get_real_usage(user_id)["disk_mb"]
    if used_mb + (extra_bytes / (1024 * 1024)) > lim.disk_quota:
        raise QuotaError(f"سهمیه فضای دیسک تکمیل است (حداکثر {lim.disk_quota} MB).")


def set_user_package(user_id: int, package_id: Optional[int]) -> None:
    """Assign (or clear) a package for a user. Validates the package exists."""
    with database.connect() as conn:
        if package_id:
            r = conn.execute("SELECT id FROM packages WHERE id = ?", (package_id,)).fetchone()
            if r is None:
                raise QuotaError("پکیج یافت نشد.")
        cur = conn.execute("UPDATE users SET package_id = ? WHERE id = ?", (package_id, user_id))
        conn.commit()
        if cur.rowcount == 0:
            raise QuotaError("کاربر یافت نشد.")