"""Cron job management service.

Jobs are stored in the panel DB and (optionally) installed into the system
crontab via the sysops driver. Schedule strings are validated against a
strict cron pattern before storage.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Optional

from .. import auth, database

CRON_FIELD_RE = re.compile(r"^[0-9*,/\-\sL#?]+(\s+[0-9*,/\-\sL#?]+){4}$")


class CronServiceError(ValueError):
    """Raised for invalid cron operations."""


@dataclass
class CronRow:
    id: int
    user_id: int
    name: str
    schedule: str
    command: str
    enabled: bool
    created_at: float


def _validate_schedule(schedule: str) -> str:
    schedule = (schedule or "").strip()
    if not CRON_FIELD_RE.match(schedule):
        raise CronServiceError("فرمت زمان‌بندی cron نامعتبر است (۵ فیلد: دقیقه ساعت روز ماه هفته).")
    return schedule


def _validate_command(command: str) -> str:
    command = (command or "").strip()
    if not command:
        raise CronServiceError("دستور cron نمی‌تواند خالی باشد.")
    # Block shell metacharacters that could enable injection into crontab.
    if re.search(r"[;|&`$><\n\r]", command):
        raise CronServiceError("دستور شامل کاراکترهای مجاز نیست.")
    return command


def create_cron(user_id: int, schedule: str, command: str, name: str = "", actor: Optional[auth.Principal] = None) -> CronRow:
    schedule = _validate_schedule(schedule)
    command = _validate_command(command)

    with database.connect() as conn:
        try:
            cur = conn.execute(
                "INSERT INTO cron_jobs (user_id, name, schedule, command, enabled, created_at)"
                " VALUES (?, ?, ?, ?, 1, ?)",
                (user_id, name, schedule, command, time.time()),
            )
            conn.commit()
            row_id = int(cur.lastrowid)
        except Exception as exc:  # noqa: BLE001
            if "UNIQUE" in str(exc):
                raise CronServiceError("این cron قبلاً وجود دارد.") from exc
            raise

    if actor:
        auth.audit(actor.id, actor.username, "cron.create", f"job={schedule} {command}")
    return get_cron(row_id)  # type: ignore[return-value]


def get_cron(cron_id: int) -> Optional[CronRow]:
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM cron_jobs WHERE id = ?", (cron_id,)).fetchone()
    return _to_row(r) if r else None


def list_crons(user_id: Optional[int] = None) -> list[CronRow]:
    with database.connect() as conn:
        if user_id is None:
            rows = conn.execute("SELECT * FROM cron_jobs ORDER BY id").fetchall()
        else:
            rows = conn.execute("SELECT * FROM cron_jobs WHERE user_id = ? ORDER BY id", (user_id,)).fetchall()
    return [_to_row(r) for r in rows]


def set_enabled(cron_id: int, enabled: bool, actor: Optional[auth.Principal] = None) -> None:
    with database.connect() as conn:
        cur = conn.execute("UPDATE cron_jobs SET enabled = ? WHERE id = ?", (1 if enabled else 0, cron_id))
        conn.commit()
        if cur.rowcount == 0:
            raise CronServiceError("cron یافت نشد.")
    if actor:
        auth.audit(actor.id, actor.username, "cron.toggle", f"id={cron_id} enabled={enabled}")


def remove_cron(cron_id: int, actor: Optional[auth.Principal] = None) -> None:
    with database.connect() as conn:
        cur = conn.execute("DELETE FROM cron_jobs WHERE id = ?", (cron_id,))
        conn.commit()
        if cur.rowcount == 0:
            raise CronServiceError("cron یافت نشد.")
    if actor:
        auth.audit(actor.id, actor.username, "cron.delete", f"id={cron_id}")


def _to_row(r) -> CronRow:
    return CronRow(id=r["id"], user_id=r["user_id"], name=r["name"], schedule=r["schedule"], command=r["command"], enabled=bool(r["enabled"]), created_at=r["created_at"])