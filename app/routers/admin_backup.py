"""Admin Backup/Transfer (/admin/backup) — DirectAdmin CMD_ADMIN_BACKUP equivalent."""
from __future__ import annotations

import time
from urllib.parse import quote

from fastapi import APIRouter, Request, Form
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import auth, database, deps
from ..services import backup as backup_service
from ..services import domains as domain_service
from ..services import mysql as mysql_service
from ..services import scheduler as sched_service
from ..services import users as user_service

router = APIRouter(prefix="/admin/backup", tags=["admin-backup"])
from ..templating import templates


def _ensure_admin_crons_table() -> None:
    with database.connect() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS admin_backup_crons ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " cron_min TEXT NOT NULL DEFAULT '0',"
            " cron_hour TEXT NOT NULL DEFAULT '5',"
            " cron_dom TEXT NOT NULL DEFAULT '*',"
            " cron_month TEXT NOT NULL DEFAULT '*',"
            " cron_dow TEXT NOT NULL DEFAULT '*',"
            " who_mode TEXT NOT NULL DEFAULT 'all',"
            " who_users TEXT NOT NULL DEFAULT '[]',"
            " where_path TEXT NOT NULL DEFAULT '/home/admin/admin_backups',"
            " what_mode TEXT NOT NULL DEFAULT 'All Data',"
            " created_at REAL NOT NULL DEFAULT (strftime('%s','now'))"
            ")"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS admin_backup_jobs ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " status TEXT NOT NULL DEFAULT 'queued',"
            " progress INTEGER NOT NULL DEFAULT 0,"
            " current_step TEXT NOT NULL DEFAULT 'Queued — waiting for worker',"
            " log TEXT NOT NULL DEFAULT '',"
            " user_ids_json TEXT NOT NULL DEFAULT '[]',"
            " created_at REAL NOT NULL DEFAULT (strftime('%s','now'))"
            ")"
        )
        conn.commit()


import threading as _threading
_BK_LOCK = _threading.Lock()


def _run_backup_job_worker(job_id: int, target_ids: list[int], actor_id: int, actor_name: str) -> None:
    import time as _t
    def _upd(status: str, pct: int, step: str, line: str = "") -> None:
        with database.connect() as conn:
            cur_log = conn.execute("SELECT log FROM admin_backup_jobs WHERE id = ?", (job_id,)).fetchone()
            prev = (cur_log["log"] + "\n") if cur_log and cur_log["log"] else ""
            new_log = (prev + line).strip() if line else prev.strip()
            conn.execute(
                "UPDATE admin_backup_jobs SET status = ?, progress = ?, current_step = ?, log = ? WHERE id = ?",
                (status, pct, step, new_log, job_id),
            )
            conn.commit()

    with _BK_LOCK:
        total = max(1, len(target_ids))
        _upd("running", 5, "Starting backup queue...", f"[{_t.strftime('%H:%M:%S')}] Worker acquired lock for {total} user(s).")
        created = 0
        for idx, uid in enumerate(target_ids):
            u = user_service.get_user(uid)
            if not u:
                continue
            base_pct = int((idx / total) * 90) + 5
            _upd("running", base_pct, f"Backing up {u.username}: Domains & Web files...", f"[{_t.strftime('%H:%M:%S')}] -> User {u.username}: collecting webroots, MySQL DBs, emails & DNS...")
            try:
                _upd("running", min(95, base_pct + int(45 / total)), f"Backing up {u.username}: Databases, E-Mail & Compressing .tar.gz...")
                b = backup_service.create_full_account_backup(u.id)
                created += 1
                _upd("running", min(95, base_pct + int(85 / total)), f"Finished {u.username}", f"[{_t.strftime('%H:%M:%S')}]    OK: {b.path} ({b.size} bytes)")
            except Exception as exc:
                _upd("running", min(95, base_pct + int(85 / total)), f"Error on {u.username}", f"[{_t.strftime('%H:%M:%S')}]    ERROR: {exc}")
        auth.audit(actor_id, actor_name, "admin.backup.run", f"job={job_id} created={created}", "")
        _upd("completed", 100, f"Completed: {created} archive(s) created.", f"[{_t.strftime('%H:%M:%S')}] All backup tasks finished.")


@router.get("")
def admin_backup_page(request: Request, restore_dir: str = "/home/admin/admin_backups", msg: str = "", kind: str = "ok"):
    import json
    import shlex
    from .. import config
    from ..sysops import get_sysops
    principal = deps.require_admin(request)
    _ensure_admin_crons_table()
    users = user_service.list_users()
    restore_dir = (restore_dir or "/home/admin/admin_backups").strip()
    restore_files: list[str] = []
    if config.SYSOPS_MODE in ("ssh", "local_sudo"):
        drv = get_sysops()
        _, flist, _ = drv._exec(
            f"ls -1 {shlex.quote(restore_dir)} 2>/dev/null | grep -E '\\.(tar\\.gz|tar\\.zst|sql\\.gz)$' || true",
            sudo=True, check=False,
        )
        restore_files = [ln.strip() for ln in flist.splitlines() if ln.strip()]

    with database.connect() as conn:
        backups = [dict(r) for r in conn.execute(
            "SELECT b.*, u.username FROM backups b JOIN users u ON u.id = b.user_id ORDER BY b.id DESC LIMIT 50"
        ).fetchall()]
        raw_crons = [dict(r) for r in conn.execute("SELECT * FROM admin_backup_crons ORDER BY id DESC").fetchall()]
        crons = []
        for rc in raw_crons:
            rc["users_list"] = json.loads(rc.get("who_users") or "[]")
            crons.append(rc)
        ips = [dict(r) for r in conn.execute("SELECT ip FROM server_ips ORDER BY ip").fetchall()] if _table_exists(conn, "server_ips") else []
        if not ips:
            ips = [{"ip": "192.168.100.137"}]
        settings = {
            r["key"]: r["value"]
            for r in conn.execute("SELECT key, value FROM panel_settings WHERE key LIKE 'admin_bk_%'").fetchall()
        }
    return templates.TemplateResponse(
        request,
        "admin_backup.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "admin_backup",
            "users": users,
            "backups": backups,
            "restore_dir": restore_dir,
            "restore_files": restore_files,
            "crons": crons,
            "ips": ips,
            "settings": settings,
            "msg": msg,
            "kind": kind,
        },
    )


def _table_exists(conn, name: str) -> bool:
    row = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone()
    return row is not None


@router.post("/run")
async def run_admin_backup(request: Request):
    principal = deps.require_admin(request)
    form = await request.form()
    who = str(form.get("who", "all"))
    selected_ids = {int(x) for x in form.getlist("selected_users") if str(x).isdigit()}
    skip_suspended = form.get("skip_suspended") == "1"

    when = str(form.get("when", "now")).strip()
    c_min = str(form.get("cron_minute", "0")).strip() or "0"
    c_hour = str(form.get("cron_hour", "5")).strip() or "5"
    c_dom = str(form.get("cron_dom", "*")).strip() or "*"
    c_mon = str(form.get("cron_month", "*")).strip() or "*"
    c_dow = str(form.get("cron_dow", "*")).strip() or "*"
    cron_expr = f"{c_min} {c_hour} {c_dom} {c_mon} {c_dow}"
    if c_dow != "*":
        cron_min = 10080
    elif c_hour.startswith("*/") and c_hour[2:].isdigit():
        cron_min = max(60, int(c_hour[2:]) * 60)
    elif c_hour == "*":
        cron_min = 60
    else:
        cron_min = 1440

    users = user_service.list_users()
    targets = []
    for u in users:
        if skip_suspended and not u.active:
            continue
        if who == "selected" and u.id not in selected_ids:
            continue
        if who == "except" and u.id in selected_ids:
            continue
        targets.append(u)

    if when == "cron":
        import datetime as _dt
        import json
        _ensure_admin_crons_table()
        where_mode = str(form.get("where", "local")).strip()
        local_path = str(form.get("local_path", "/home/admin/admin_backups")).strip() or "/home/admin/admin_backups"
        ftp_ip = str(form.get("ftp_ip", "")).strip()
        ftp_path = str(form.get("ftp_path", "/")).strip() or "/"
        ftp_port = str(form.get("ftp_port", "21")).strip() or "21"
        ftp_sec = str(form.get("ftp_secure", "no")).strip()
        append_kind = str(form.get("append_to_path", "")).strip()
        now_dt = _dt.datetime.now()
        suffix_map = {
            "dow": "/" + now_dt.strftime("%A"),
            "dom": "/" + str(now_dt.day),
            "wom": f"/week-{(now_dt.day - 1) // 7 + 1}",
            "month": "/" + now_dt.strftime("%b"),
            "date": "/" + now_dt.strftime("%Y-%m-%d"),
            "custom": "/" + str(form.get("custom_append", "")).strip().lstrip("/"),
        }
        suffix = suffix_map.get(append_kind, "")
        if where_mode == "ftp" and ftp_ip:
            proto = ftp_sec if ftp_sec in ("ftps", "sftp") else "ftp"
            where_str = f"{proto}://{ftp_ip}:{ftp_port}{ftp_path.rstrip('/')}{suffix}"
        else:
            where_str = f"{local_path.rstrip('/')}{suffix}"
        what_str = "Selected Data" if str(form.get("what", "all")) == "selected" else "All Data"
        who_names = [u.username for u in targets]
        with database.connect() as conn:
            conn.execute(
                "INSERT INTO admin_backup_crons (cron_min, cron_hour, cron_dom, cron_month, cron_dow, who_mode, who_users, where_path, what_mode)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (c_min, c_hour, c_dom, c_mon, c_dow, who, json.dumps(who_names), where_str, what_str),
            )
            conn.commit()
        auth.audit(principal.id, principal.username, "admin.backup.cron", f"expr={cron_expr} users={len(who_names)}", "")
        return RedirectResponse("/admin/backup?msg=" + quote(f"Cron backup scheduled ({cron_expr}) for {len(who_names)} user(s).") + "&kind=ok", status_code=303)

    import json
    _ensure_admin_crons_table()
    target_ids = [u.id for u in targets]
    with database.connect() as conn:
        cur = conn.execute(
            "INSERT INTO admin_backup_jobs (status, progress, current_step, log, user_ids_json)"
            " VALUES ('queued', 0, 'Queued — waiting for backup worker...', 'Job queued.', ?)",
            (json.dumps(target_ids),),
        )
        conn.commit()
        job_id = int(cur.lastrowid)
    _threading.Thread(
        target=_run_backup_job_worker,
        args=(job_id, target_ids, principal.id, principal.username),
        daemon=True,
    ).start()
    return RedirectResponse(f"/admin/backup/job/{job_id}", status_code=303)


@router.post("/restore")
async def admin_restore_submit(request: Request):
    import shlex
    from .. import config
    from ..sysops import get_sysops
    principal = deps.require_admin(request)
    form = await request.form()
    rdir = str(form.get("restore_dir", "/home/admin/admin_backups")).strip() or "/home/admin/admin_backups"
    files = [str(f).strip() for f in form.getlist("restore_files") if str(f).strip()]
    if not files:
        return RedirectResponse("/admin/backup?msg=" + quote("No backup file selected.") + "&kind=error", status_code=303)
    restored = 0
    if config.SYSOPS_MODE in ("ssh", "local_sudo"):
        drv = get_sysops()
        for fname in files:
            if "/" in fname or ".." in fname:
                continue
            fpath = f"{rdir.rstrip('/')}/{fname}"
            stage = f"/tmp/np_adm_res_{restored}"
            try:
                _, listing, _ = drv._exec(f"tar -tzf {shlex.quote(fpath)}", sudo=True)
                for m in listing.splitlines():
                    if m.strip().lstrip("./").startswith("/") or ".." in m.split("/"):
                        raise ValueError("Unsafe path in archive")
                drv._exec(
                    f"rm -rf {shlex.quote(stage)} && mkdir -p {shlex.quote(stage)} && "
                    f"tar -xzf {shlex.quote(fpath)} -C {shlex.quote(stage)} && "
                    f"(if [ -d {shlex.quote(stage)}/web ]; then cp -a {shlex.quote(stage)}/web/. /var/www/; fi) && "
                    f"(if [ -d {shlex.quote(stage)}/mail ]; then cp -a {shlex.quote(stage)}/mail/. /var/mail/; fi) && "
                    f"rm -rf {shlex.quote(stage)}",
                    sudo=True, timeout=120.0,
                )
                restored += 1
            except Exception:
                pass
    auth.audit(principal.id, principal.username, "admin.backup.restore", f"files={restored}", "")
    return RedirectResponse("/admin/backup?msg=" + quote(f"Restored {restored} backup archive(s).") + "&kind=ok", status_code=303)


@router.get("/job/{job_id}")
def backup_job_page(request: Request, job_id: int):
    principal = deps.require_admin(request)
    return templates.TemplateResponse(
        request,
        "admin_backup_progress.html",
        {"app_name": "NadPanel", "principal": principal, "active": "admin_backup", "job_id": job_id},
    )


@router.get("/job/{job_id}/status")
def backup_job_status(request: Request, job_id: int):
    from fastapi.responses import JSONResponse
    deps.require_admin(request)
    _ensure_admin_crons_table()
    with database.connect() as conn:
        r = conn.execute("SELECT status, progress, current_step, log FROM admin_backup_jobs WHERE id = ?", (job_id,)).fetchone()
    if not r:
        return JSONResponse({"status": "not_found", "progress": 0, "current_step": "Not found", "log": ""}, status_code=404)
    return JSONResponse(dict(r))


@router.post("/crons/{cron_id}/delete")
def delete_admin_backup_cron(request: Request, cron_id: int):
    principal = deps.require_admin(request)
    _ensure_admin_crons_table()
    with database.connect() as conn:
        conn.execute("DELETE FROM admin_backup_crons WHERE id = ?", (cron_id,))
        conn.commit()
    auth.audit(principal.id, principal.username, "admin.backup.cron.delete", f"id={cron_id}", "")
    return RedirectResponse("/admin/backup?msg=" + quote("Backup cron deleted") + "&kind=ok", status_code=303)


@router.post("/crons/bulk")
async def bulk_admin_backup_crons(request: Request):
    import json
    principal = deps.require_admin(request)
    _ensure_admin_crons_table()
    form = await request.form()
    action = str(form.get("cron_action", "")).strip()
    cids = [int(x) for x in form.getlist("cron_ids") if str(x).isdigit()]
    if not cids:
        return RedirectResponse("/admin/backup?msg=" + quote("No cron selected.") + "&kind=error", status_code=303)
    with database.connect() as conn:
        rows = [dict(r) for r in conn.execute(
            f"SELECT * FROM admin_backup_crons WHERE id IN ({','.join('?' for _ in cids)})", tuple(cids)
        ).fetchall()]
        if action == "delete":
            conn.execute(f"DELETE FROM admin_backup_crons WHERE id IN ({','.join('?' for _ in cids)})", tuple(cids))
            conn.commit()
            return RedirectResponse("/admin/backup?msg=" + quote(f"Deleted {len(cids)} backup cron(s).") + "&kind=ok", status_code=303)
        if action == "duplicate":
            for r in rows:
                conn.execute(
                    "INSERT INTO admin_backup_crons (cron_min, cron_hour, cron_dom, cron_month, cron_dow, who_mode, who_users, where_path, what_mode)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (r["cron_min"], r["cron_hour"], r["cron_dom"], r["cron_month"], r["cron_dow"],
                     r["who_mode"], r["who_users"], r["where_path"], r["what_mode"]),
                )
            conn.commit()
            return RedirectResponse("/admin/backup?msg=" + quote(f"Duplicated {len(rows)} backup cron(s).") + "&kind=ok", status_code=303)
    if action == "run":
        ran = 0
        all_users = {u.username: u for u in user_service.list_users()}
        for r in rows:
            for uname in json.loads(r.get("who_users") or "[]"):
                u = all_users.get(uname)
                if u:
                    try:
                        backup_service.create_full_account_backup(u.id, actor=principal)
                        ran += 1
                    except Exception:
                        pass
        return RedirectResponse("/admin/backup?msg=" + quote(f"Ran cron backup: {ran} archive(s) created.") + "&kind=ok", status_code=303)
    return RedirectResponse("/admin/backup", status_code=303)


@router.post("/settings")
def save_admin_backup_settings(
    request: Request,
    notify_msg: str = Form("0"),
    local_ns: str = Form("0"),
    restore_spf: str = Form("0"),
):
    principal = deps.require_admin(request)
    now = time.time()
    pairs = {
        "admin_bk_notify": "1" if notify_msg == "1" else "0",
        "admin_bk_local_ns": "1" if local_ns == "1" else "0",
        "admin_bk_restore_spf": "1" if restore_spf == "1" else "0",
    }
    with database.connect() as conn:
        for k, v in pairs.items():
            conn.execute(
                "INSERT INTO panel_settings (key, value, updated_at) VALUES (?, ?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (k, v, now),
            )
        conn.commit()
    return RedirectResponse("/admin/backup?msg=" + quote("Backup/Restore settings saved") + "&kind=ok", status_code=303)
