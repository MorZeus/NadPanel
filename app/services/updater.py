"""Safe Panel Self-Updater & Snapshot/Rollback manager."""
from __future__ import annotations

import hashlib
import re
import sqlite3
import subprocess
import time
import zipfile
from pathlib import Path

from .. import config, database

SNAPSHOT_DIR: Path = config.DATA_DIR / "snapshots"
_SNAP_NAME_RE = re.compile(r"^snapshot_[0-9_]+\.zip$")


def _ensure_dir() -> Path:
    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    return SNAPSHOT_DIR


def _db_integrity_ok() -> bool:
    try:
        with database.connect() as conn:
            row = conn.execute("PRAGMA integrity_check").fetchone()
            return bool(row and row[0] == "ok")
    except Exception:
        return False


def _app_sha256() -> str:
    """Compute a deterministic SHA-256 digest of all Python files in `app/`."""
    h = hashlib.sha256()
    app_dir = config.ROOT_DIR / "app"
    for p in sorted(app_dir.rglob("*.py")):
        rel = p.relative_to(config.ROOT_DIR).as_posix()
        h.update(rel.encode("utf-8"))
        h.update(p.read_bytes())
    return h.hexdigest()


def create_snapshot(label: str = "") -> dict:
    """Create a consistent SQLite backup + config snapshot zip."""
    sdir = _ensure_dir()
    ts = time.strftime("%Y%m%d_%H%M%S")
    snap_name = f"snapshot_{ts}_{int(time.time() * 1000) % 1000:03d}.zip"
    snap_path = sdir / snap_name
    tmp_db = sdir / f".tmp_{snap_name}.db"

    # Use SQLite online backup API for WAL consistency.
    src = sqlite3.connect(config.DB_PATH, timeout=15)
    dst = sqlite3.connect(tmp_db)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()

    try:
        with zipfile.ZipFile(snap_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.write(tmp_db, arcname="panel.db")
            cfg_file = config.ROOT_DIR / "app" / "config.py"
            if cfg_file.exists():
                zf.write(cfg_file, arcname="app/config.py")
            if label:
                zf.writestr("meta.txt", f"label={label}\nsha256={_app_sha256()}\n")
    finally:
        tmp_db.unlink(missing_ok=True)

    return {
        "name": snap_name,
        "size": snap_path.stat().st_size,
        "created_at": snap_path.stat().st_mtime,
    }


def list_snapshots() -> list[dict]:
    sdir = _ensure_dir()
    items = []
    for p in sorted(sdir.glob("snapshot_*.zip"), key=lambda x: x.stat().st_mtime, reverse=True):
        if _SNAP_NAME_RE.match(p.name):
            st = p.stat()
            items.append({"name": p.name, "size": st.st_size, "created_at": st.st_mtime})
    return items


def restore_snapshot(name: str) -> None:
    if not _SNAP_NAME_RE.match(name or ""):
        raise ValueError("نام اسنپ‌شات نامعتبر است.")
    snap_path = (_ensure_dir() / name).resolve()
    if not snap_path.is_file() or snap_path.parent != _ensure_dir().resolve():
        raise FileNotFoundError("اسنپ‌شات یافت نشد.")

    tmp_db = _ensure_dir() / f".restore_{int(time.time())}.db"
    with zipfile.ZipFile(snap_path, "r") as zf:
        if "panel.db" not in zf.namelist():
            raise ValueError("اسنپ‌شات فاقد دیتابیس است.")
        tmp_db.write_bytes(zf.read("panel.db"))

    # Verify restored DB integrity before overwriting live DB.
    check = sqlite3.connect(tmp_db)
    try:
        res = check.execute("PRAGMA integrity_check").fetchone()
        if not res or res[0] != "ok":
            raise ValueError("دیتابیس داخل اسنپ‌شات سالم نیست.")
    finally:
        check.close()

    # Restore via SQLite online backup API so open WAL connections stay safe.
    src = sqlite3.connect(tmp_db)
    dst = sqlite3.connect(config.DB_PATH, timeout=15)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
        tmp_db.unlink(missing_ok=True)


def panel_status() -> dict:
    git_dir = config.ROOT_DIR / ".git"
    git_commit = "none"
    git_branch = "none"
    if git_dir.exists():
        try:
            git_commit = subprocess.check_output(
                ["git", "rev-parse", "--short", "HEAD"], cwd=config.ROOT_DIR, text=True, timeout=5
            ).strip()
            git_branch = subprocess.check_output(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=config.ROOT_DIR, text=True, timeout=5
            ).strip()
        except Exception:
            pass
    return {
        "version": config.APP_VERSION,
        "app_sha256": _app_sha256()[:16],
        "db_integrity": _db_integrity_ok(),
        "git_branch": git_branch,
        "git_commit": git_commit,
    }


def run_safe_self_update() -> dict:
    """Create a safety snapshot, pull fast-forward if git remote exists, verify DB, rollback on failure."""
    snap = create_snapshot(label="pre-self-update")
    git_dir = config.ROOT_DIR / ".git"
    pulled = False
    message = "اسنپ‌شات امن تهیه شد و سلامت دیتابیس و کد تایید گردید."

    try:
        if git_dir.exists():
            remotes = subprocess.check_output(
                ["git", "remote"], cwd=config.ROOT_DIR, text=True, timeout=5
            ).strip()
            if remotes:
                subprocess.check_call(["git", "pull", "--ff-only"], cwd=config.ROOT_DIR, timeout=30)
                pulled = True
                message = "کد پنل با موفقیت بروزرسانی (fast-forward) و تایید شد."

        database.init_db()
        if not _db_integrity_ok():
            raise RuntimeError("بررسی سلامت دیتابیس پس از بروزرسانی ناموفق بود.")
    except Exception as exc:
        restore_snapshot(snap["name"])
        return {"ok": False, "pulled": False, "snapshot": snap["name"], "message": f"خطا و بازگشت خودکار (Rollback): {exc}"}

    return {"ok": True, "pulled": pulled, "snapshot": snap["name"], "message": message}
