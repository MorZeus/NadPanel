"""Backup management service.

Backups are created through the sysops driver (which decides where the
file lives: local data dir in dev mode, /var/backups/hostpanel on the
host in ssh mode). The panel only tracks metadata in the ``backups``
table and proxies downloads/deletes to the driver.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Optional

from .. import auth, database
from ..sysops import get_sysops


class BackupServiceError(ValueError):
    """Raised for invalid backup operations."""


@dataclass
class BackupRow:
    id: int
    user_id: int
    kind: str
    target: str
    path: str
    size: int
    created_at: float


_KINDS = ("database", "webroot", "full")


def create_backup(user_id: int, kind: str, target: str,
                  actor: Optional[auth.Principal] = None) -> BackupRow:
    kind = (kind or "").strip().lower()
    target = (target or "").strip().lower()
    if kind not in _KINDS:
        raise BackupServiceError("نوع backup نامعتبر است (database یا webroot).")
    if not target:
        raise BackupServiceError("هدف backup خالی است.")

    ops = get_sysops()
    if kind == "database":
        info = ops.backup_database(target)
    else:
        info = ops.backup_webroot(target)

    with database.connect() as conn:
        cur = conn.execute(
            "INSERT INTO backups (user_id, kind, target, path, size, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, kind, target, info.path, info.size, info.created_at),
        )
        conn.commit()
        row_id = int(cur.lastrowid)

    if actor:
        auth.audit(actor.id, actor.username, "backup.create",
                   f"kind={kind} target={target} size={info.size}")
    return get_backup(row_id)  # type: ignore[return-value]


def list_backups(user_id: Optional[int] = None) -> list[BackupRow]:
    with database.connect() as conn:
        if user_id is None:
            rows = conn.execute("SELECT * FROM backups ORDER BY id DESC").fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM backups WHERE user_id = ? ORDER BY id DESC", (user_id,)
            ).fetchall()
    return [_to_row(r) for r in rows]


def get_backup(backup_id: int) -> Optional[BackupRow]:
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM backups WHERE id = ?", (backup_id,)).fetchone()
    return _to_row(r) if r else None


def read_backup(backup_id: int) -> bytes:
    row = get_backup(backup_id)
    if row is None:
        raise BackupServiceError("backup یافت نشد.")
    return get_sysops().read_backup(row.path)


def remove_backup(backup_id: int, actor: Optional[auth.Principal] = None) -> None:
    row = get_backup(backup_id)
    if row is None:
        raise BackupServiceError("backup یافت نشد.")
    try:
        get_sysops().remove_backup(row.path)
    except Exception:
        auth.audit(None, "system", "backup.remove_failed", f"path={row.path}")
        raise
    with database.connect() as conn:
        conn.execute("DELETE FROM backups WHERE id = ?", (backup_id,))
        conn.commit()
    if actor:
        auth.audit(actor.id, actor.username, "backup.delete",
                   f"kind={row.kind} target={row.target}")


def create_full_account_backup(user_id: int, actor: Optional[auth.Principal] = None) -> BackupRow:
    """Create a portable DirectAdmin-style .tar.gz full backup (web + DB + mail + metadata)."""
    import io
    import json
    import shlex
    import tarfile
    from .. import config

    with database.connect() as conn:
        u = conn.execute("SELECT id, username, email, role FROM users WHERE id = ?", (user_id,)).fetchone()
        if not u:
            raise BackupServiceError("User not found.")
        doms = [r["domain"] for r in conn.execute("SELECT domain FROM domains WHERE user_id = ?", (user_id,)).fetchall()]
        dbs = [r["name"] for r in conn.execute("SELECT name FROM mysql_databases WHERE user_id = ?", (user_id,)).fetchall()]
        mails = [r["address"] for r in conn.execute("SELECT address FROM email_accounts WHERE user_id = ?", (user_id,)).fetchall()]
        dns = [dict(r) for r in conn.execute(
            f"SELECT domain, name, type, value, ttl, priority FROM dns_records WHERE domain IN ({','.join('?' for _ in doms) or 'NULL'})",
            tuple(doms),
        ).fetchall()] if doms else []

    uname = u["username"]
    ts = int(time.time())
    meta = {
        "panel": "NadPanel",
        "username": uname,
        "email": u["email"],
        "role": u["role"],
        "domains": doms,
        "databases": dbs,
        "mailboxes": mails,
        "dns_records": dns,
        "created_at": ts,
    }

    if config.SYSOPS_MODE in ("ssh", "local_sudo"):
        drv = get_sysops()
        out_path = f"/var/backups/hostpanel/full_{uname}_{ts}.tar.gz"
        stage = f"/tmp/np_bk_{uname}_{ts}"
        cmds = [
            f"rm -rf {shlex.quote(stage)} && mkdir -p {shlex.quote(stage)}/web {shlex.quote(stage)}/mysql {shlex.quote(stage)}/mail /var/backups/hostpanel",
        ]
        for d in doms:
            cmds.append(f"if [ -d /var/www/{shlex.quote(d)} ]; then cp -a /var/www/{shlex.quote(d)} {shlex.quote(stage)}/web/; fi")
            cmds.append(f"if [ -d /var/mail/{shlex.quote(d)} ]; then cp -a /var/mail/{shlex.quote(d)} {shlex.quote(stage)}/mail/; fi")
        for dbn in dbs:
            cmds.append(f"mysqldump --single-transaction {shlex.quote(dbn)} > {shlex.quote(stage)}/mysql/{shlex.quote(dbn)}.sql 2>/dev/null || true")
        drv._exec(" && ".join(cmds), sudo=True, timeout=120.0)
        drv._exec(f"tee {shlex.quote(stage)}/account_meta.json >/dev/null", sudo=True, stdin_data=json.dumps(meta, indent=2))
        drv._exec(
            f"tar -czf {shlex.quote(out_path)} -C {shlex.quote(stage)} . && rm -rf {shlex.quote(stage)}",
            sudo=True, timeout=120.0,
        )
        _, sz_out, _ = drv._exec(f"stat -c %s {shlex.quote(out_path)}", sudo=True)
        size = int(sz_out.strip() or 0)
    else:
        bdir = config.DATA_DIR / "backups"
        bdir.mkdir(parents=True, exist_ok=True)
        out_file = bdir / f"full_{uname}_{ts}.tar.gz"
        with tarfile.open(out_file, "w:gz") as tf:
            raw_meta = json.dumps(meta, indent=2).encode("utf-8")
            ti = tarfile.TarInfo("account_meta.json")
            ti.size = len(raw_meta)
            tf.addfile(ti, io.BytesIO(raw_meta))
            for d in doms:
                troot = config.TENANTS_DIR / d
                if troot.exists():
                    tf.add(troot, arcname=f"web/{d}")
        out_path = str(out_file)
        size = out_file.stat().st_size

    with database.connect() as conn:
        cur = conn.execute(
            "INSERT INTO backups (user_id, kind, target, path, size, created_at) VALUES (?, 'full', ?, ?, ?, ?)",
            (user_id, uname, out_path, size, float(ts)),
        )
        conn.commit()
        row_id = int(cur.lastrowid)
    if actor:
        auth.audit(actor.id, actor.username, "backup.full.create", f"user={uname} size={size}")
    return get_backup(row_id)  # type: ignore[return-value]


def restore_full_account_backup(backup_id: int, actor: Optional[auth.Principal] = None) -> None:
    """Safely restore a full account .tar.gz bundle (with TarSlip path validation)."""
    import shlex
    import tarfile
    from .. import config

    row = get_backup(backup_id)
    if row is None or row.kind != "full":
        raise BackupServiceError("Full backup not found.")

    if config.SYSOPS_MODE in ("ssh", "local_sudo"):
        drv = get_sysops()
        stage = f"/tmp/np_restore_{row.id}_{int(time.time())}"
        # Validate archive entries for TarSlip before extracting
        _, listing, _ = drv._exec(f"tar -tzf {shlex.quote(row.path)}", sudo=True)
        for member in listing.splitlines():
            m = member.strip().lstrip("./")
            if m.startswith("/") or ".." in m.split("/"):
                raise BackupServiceError("Unsafe path detected in backup archive.")
        drv._exec(f"mkdir -p {shlex.quote(stage)} && tar -xzf {shlex.quote(row.path)} -C {shlex.quote(stage)}", sudo=True, timeout=120.0)
        drv._exec(
            f"if [ -d {shlex.quote(stage)}/web ]; then cp -a {shlex.quote(stage)}/web/. /var/www/; fi && "
            f"if [ -d {shlex.quote(stage)}/mail ]; then cp -a {shlex.quote(stage)}/mail/. /var/mail/; fi && "
            f"for f in {shlex.quote(stage)}/mysql/*.sql; do [ -f \"$f\" ] && db=$(basename \"$f\" .sql) && mysql \"$db\" < \"$f\" 2>/dev/null || true; done && "
            f"rm -rf {shlex.quote(stage)}",
            sudo=True, timeout=120.0,
        )
    else:
        with tarfile.open(row.path, "r:gz") as tf:
            for member in tf.getmembers():
                if member.name.startswith("/") or ".." in member.name.split("/"):
                    raise BackupServiceError("Unsafe path detected in backup archive.")
    if actor:
        auth.audit(actor.id, actor.username, "backup.full.restore", f"id={backup_id} target={row.target}")


def _to_row(r) -> BackupRow:
    return BackupRow(id=r["id"], user_id=r["user_id"], kind=r["kind"],
                     target=r["target"], path=r["path"], size=r["size"],
                     created_at=r["created_at"])