"""End-to-end test for scheduled (automatic) backups.

Verifies the real background scheduler thread: creates a schedule via the
panel, forces it due by rewriting next_run in the shared SQLite DB, then
waits for the server's daemon thread to produce a backup row.
"""
from __future__ import annotations

import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

BASE = "http://127.0.0.1:8000"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault("HP_SYSOPS_MODE", "dev")


def _opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))


def _get(opener, path):
    try:
        with opener.open(BASE + path, timeout=30) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _post(opener, path, fields):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(BASE + path, data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=60) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _force_due(schedule_id: int) -> None:
    """Make the schedule due now (test-only manipulation of next_run)."""
    from app import config
    import sqlite3
    conn = sqlite3.connect(config.DB_PATH, timeout=15)
    try:
        conn.execute("UPDATE backup_schedules SET next_run = 0 WHERE id = ?", (schedule_id,))
        conn.commit()
    finally:
        conn.close()


def _db():
    from app import config
    import sqlite3
    conn = sqlite3.connect(config.DB_PATH, timeout=15)
    return conn


def _count_backups(target: str) -> int:
    conn = _db()
    try:
        r = conn.execute("SELECT COUNT(*) FROM backups WHERE target = ?", (target,)).fetchone()
        return int(r[0]) if r else 0
    finally:
        conn.close()


def _purge_orphans(exclude_target: str) -> None:
    """Remove schedules/backups left by earlier crashed runs of this test."""
    conn = _db()
    try:
        conn.execute("DELETE FROM backup_schedules WHERE target LIKE 'schdb%' AND target != ?",
                     (exclude_target,))
        conn.execute("DELETE FROM backups WHERE target LIKE 'schdb%' AND target != ?",
                     (exclude_target,))
        conn.commit()
    finally:
        conn.close()


def _my_schedule_id(target: str):
    """Find THIS run's schedule id (not just the first form on the page)."""
    conn = _db()
    try:
        r = conn.execute("SELECT id FROM backup_schedules WHERE target = ?", (target,)).fetchone()
        return int(r[0]) if r else None
    finally:
        conn.close()


def main() -> int:
    for _ in range(30):
        try:
            _get(_opener(), "/login")
            break
        except Exception:
            time.sleep(0.5)
    else:
        print("FAIL: server unreachable")
        return 1

    results = []
    op = _opener()
    _post(op, "/login", {"username": "admin", "password": "TestPass123!"})

    ts = int(time.time())
    dbname = f"schdb{ts}"

    # Purge orphan schedules/backups from earlier crashed runs so this test
    # is fully isolated.
    _purge_orphans("")

    # Prereq: a database to back up.
    _post(op, "/mysql/create", {"name": dbname, "password": "DbPass123!"})

    # 1) Backup page shows the schedules section.
    status, body = _get(op, "/backup")
    results.append(("backup page renders", status == 200 and "زمان‌بندی" in body))

    # 2) Create a schedule (interval 60m, then forced due).
    status, body = _post(op, "/backup/schedules/create",
                         {"kind": "database", "target": dbname, "interval_min": "60"})
    results.append(("schedule created", "اضافه شد" in body))

    sched_id = _my_schedule_id(dbname)
    results.append(("schedule id located", sched_id is not None))
    if sched_id is None:
        print("FAIL  schedule id located")
        print("SOME FAILED")
        return 1

    # 3) Invalid interval rejected.
    status, body = _post(op, "/backup/schedules/create",
                         {"kind": "database", "target": dbname, "interval_min": "0"})
    results.append(("zero interval rejected", "حداقل" in body))

    # 4) Force due -> the background thread must produce a backup within ~40s.
    _force_due(sched_id)
    deadline = time.time() + 45
    produced = False
    while time.time() < deadline:
        if _count_backups(dbname) >= 1:
            produced = True
            break
        time.sleep(2)
    results.append(("scheduler produced backup", produced))

    # 5) Backup appears in the panel list too.
    status, body = _get(op, "/backup")
    results.append(("backup listed", dbname in body))

    # 6) Toggle off -> no further runs (next_run pushed to 0/ignored).
    _post(op, f"/backup/schedules/{sched_id}/toggle", {"enabled": "0"})
    before = _count_backups(dbname)
    time.sleep(20)  # > CHECK_INTERVAL_SEC; a disabled schedule must not run
    after = _count_backups(dbname)
    results.append(("disabled schedule idle", before == after))

    # 7) Cleanup: delete schedule, backups, db.
    _post(op, f"/backup/schedules/{sched_id}/delete", {})
    results.append(("schedule deleted", _my_schedule_id(dbname) is None))

    # Delete backup rows via panel (find ids of this target).
    status, body = _get(op, "/backup")
    # remove backups through DB directly for speed
    from app import config
    import sqlite3
    conn = sqlite3.connect(config.DB_PATH, timeout=15)
    ids = [r[0] for r in conn.execute("SELECT id FROM backups WHERE target = ?", (dbname,)).fetchall()]
    conn.close()
    for bid in ids:
        _post(op, f"/backup/{bid}/delete", {})
    results.append(("backups removed", _count_backups(dbname) == 0))

    # Delete the mysql db.
    status, body = _get(op, "/mysql")
    m = re.search(rf'<td><strong[^>]*>{dbname}</strong>.*?/mysql/(\d+)/delete', body, re.S)
    if m:
        _post(op, f"/mysql/{m.group(1)}/delete", {})

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())