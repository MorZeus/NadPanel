"""Background scheduler for recurring backups.

A daemon thread wakes every few seconds, finds enabled ``backup_schedules``
rows whose ``next_run`` has passed, runs the backup via the backup service,
prunes old backups (keeps the newest N per target) and pushes ``next_run``
forward. Failures are audited and never kill the loop.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Optional

from .. import auth, database
from . import backup as backup_service

KEEP_PER_TARGET = 10          # newest backups kept per (user, kind, target)
CHECK_INTERVAL_SEC = 15       # scheduler wake-up period
MIN_INTERVAL_MIN = 1          # minimum schedule interval

_thread: Optional[threading.Thread] = None
_stop = threading.Event()
_lock = threading.Lock()


class ScheduleError(ValueError):
    """Raised for invalid schedule operations."""


@dataclass
class ScheduleRow:
    id: int
    user_id: int
    kind: str
    target: str
    interval_min: int
    enabled: bool
    last_run: float
    next_run: float
    created_at: float


# --- CRUD ------------------------------------------------------------------
def list_schedules(user_id: Optional[int] = None) -> list[ScheduleRow]:
    with database.connect() as conn:
        if user_id is None:
            rows = conn.execute("SELECT * FROM backup_schedules ORDER BY id").fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM backup_schedules WHERE user_id = ? ORDER BY id", (user_id,)
            ).fetchall()
    return [_to_row(r) for r in rows]


def create_schedule(user_id: int, kind: str, target: str, interval_min: int,
                    actor: Optional[auth.Principal] = None) -> ScheduleRow:
    kind = (kind or "").strip().lower()
    target = (target or "").strip().lower()
    if kind not in ("database", "webroot"):
        raise ScheduleError("نوع backup نامعتبر است.")
    if not target:
        raise ScheduleError("هدف backup خالی است.")
    try:
        interval_min = int(interval_min)
    except (TypeError, ValueError):
        raise ScheduleError("فاصله زمانی نامعتبر است.") from None
    if interval_min < MIN_INTERVAL_MIN:
        raise ScheduleError(f"فاصله زمانی باید حداقل {MIN_INTERVAL_MIN} دقیقه باشد.")

    now = time.time()
    with database.connect() as conn:
        cur = conn.execute(
            "INSERT INTO backup_schedules (user_id, kind, target, interval_min, enabled,"
            " last_run, next_run, created_at) VALUES (?, ?, ?, ?, 1, 0, ?, ?)",
            (user_id, kind, target, interval_min, now + interval_min * 60, now),
        )
        conn.commit()
        row_id = int(cur.lastrowid)
    if actor:
        auth.audit(actor.id, actor.username, "backup.schedule.create",
                   f"kind={kind} target={target} interval={interval_min}m")
    return get_schedule(row_id)  # type: ignore[return-value]


def get_schedule(schedule_id: int) -> Optional[ScheduleRow]:
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM backup_schedules WHERE id = ?", (schedule_id,)).fetchone()
    return _to_row(r) if r else None


def toggle_schedule(schedule_id: int, enabled: bool,
                    actor: Optional[auth.Principal] = None) -> None:
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM backup_schedules WHERE id = ?", (schedule_id,)).fetchone()
        if r is None:
            raise ScheduleError("زمان‌بندی یافت نشد.")
        next_run = time.time() + r["interval_min"] * 60 if enabled else 0
        conn.execute("UPDATE backup_schedules SET enabled = ?, next_run = ? WHERE id = ?",
                     (1 if enabled else 0, next_run, schedule_id))
        conn.commit()
    if actor:
        auth.audit(actor.id, actor.username, "backup.schedule.toggle",
                   f"id={schedule_id} enabled={int(enabled)}")


def delete_schedule(schedule_id: int, actor: Optional[auth.Principal] = None) -> None:
    with database.connect() as conn:
        conn.execute("DELETE FROM backup_schedules WHERE id = ?", (schedule_id,))
        conn.commit()
    if actor:
        auth.audit(actor.id, actor.username, "backup.schedule.delete", f"id={schedule_id}")


# --- Execution ----------------------------------------------------------------
def run_due(now: Optional[float] = None) -> int:
    """Run every enabled schedule that is due. Returns how many ran."""
    now = now or time.time()
    ran = 0
    with database.connect() as conn:
        due = conn.execute(
            "SELECT * FROM backup_schedules WHERE enabled = 1 AND next_run <= ?", (now,)
        ).fetchall()
    for row in due:
        try:
            backup_service.create_backup(row["user_id"], row["kind"], row["target"])
            _prune(row["user_id"], row["kind"], row["target"])
            ok = True
        except Exception as exc:  # noqa: BLE001 — never kill the loop
            auth.audit(None, "system", "backup.schedule_failed",
                       f"id={row['id']} err={exc}")
            ok = False
        with database.connect() as conn:
            conn.execute(
                "UPDATE backup_schedules SET last_run = ?, next_run = ? WHERE id = ?",
                (now, now + row["interval_min"] * 60, row["id"]),
            )
            conn.commit()
        ran += 1
    return ran


def _prune(user_id: int, kind: str, target: str) -> None:
    """Keep only the newest KEEP_PER_TARGET backups for one target."""
    with database.connect() as conn:
        rows = conn.execute(
            "SELECT id, path FROM backups WHERE user_id = ? AND kind = ? AND target = ?"
            " ORDER BY id DESC", (user_id, kind, target),
        ).fetchall()
    for r in rows[KEEP_PER_TARGET:]:
        try:
            backup_service.remove_backup(r["id"])
        except Exception:
            auth.audit(None, "system", "backup.prune_failed", f"id={r['id']}")


def _loop() -> None:
    while not _stop.is_set():
        try:
            with _lock:
                run_due()
        except Exception:
            pass  # audited inside run_due; keep the thread alive
        _stop.wait(CHECK_INTERVAL_SEC)


def start() -> None:
    """Start the scheduler daemon thread (idempotent)."""
    global _thread
    if _thread is not None and _thread.is_alive():
        return
    _stop.clear()
    _thread = threading.Thread(target=_loop, name="hp-backup-scheduler", daemon=True)
    _thread.start()


def stop() -> None:
    _stop.set()


def _to_row(r) -> ScheduleRow:
    return ScheduleRow(id=r["id"], user_id=r["user_id"], kind=r["kind"],
                       target=r["target"], interval_min=r["interval_min"],
                       enabled=bool(r["enabled"]), last_run=r["last_run"],
                       next_run=r["next_run"], created_at=r["created_at"])