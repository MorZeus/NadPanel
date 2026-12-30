"""SQLite persistence layer.

All queries are parameterized (never f-strings) per the engineering
standards. A single connection helper is used; SQLite in WAL mode handles
the modest concurrency of a control panel fine.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Iterator

from . import config

_SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT    NOT NULL,
    role          TEXT    NOT NULL DEFAULT 'user',   -- admin|reseller|user
    email         TEXT    NOT NULL DEFAULT '',
    active        INTEGER NOT NULL DEFAULT 1,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until  REAL    NOT NULL DEFAULT 0,
    created_at    REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id         TEXT    PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip         TEXT    NOT NULL DEFAULT '',
    user_agent TEXT    NOT NULL DEFAULT '',
    created_at REAL    NOT NULL,
    expires_at REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER,
    username   TEXT    NOT NULL DEFAULT '',
    action     TEXT    NOT NULL,
    detail     TEXT    NOT NULL DEFAULT '',
    ip         TEXT    NOT NULL DEFAULT '',
    created_at REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS packages (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    disk_quota   INTEGER NOT NULL DEFAULT 0,   -- MB, 0 = unlimited
    max_domains  INTEGER NOT NULL DEFAULT 0,
    max_mysql    INTEGER NOT NULL DEFAULT 0,
    max_email    INTEGER NOT NULL DEFAULT 0,
    is_default   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS domains (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain       TEXT    NOT NULL,
    docroot      TEXT    NOT NULL DEFAULT '',
    php_version  TEXT    NOT NULL DEFAULT '8.1',
    ssl_mode     TEXT    NOT NULL DEFAULT 'none', -- none|le|custom
    created_at   REAL    NOT NULL,
    UNIQUE(user_id, domain)
);

CREATE TABLE IF NOT EXISTS mysql_databases (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT    NOT NULL,
    db_user      TEXT    NOT NULL,
    db_password  TEXT    NOT NULL DEFAULT '',
    created_at   REAL    NOT NULL,
    UNIQUE(user_id, name)
);

CREATE TABLE IF NOT EXISTS email_accounts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    address      TEXT    NOT NULL,
    password     TEXT    NOT NULL DEFAULT '',
    quota_mb     INTEGER NOT NULL DEFAULT 0,
    created_at   REAL    NOT NULL,
    UNIQUE(user_id, address)
);

CREATE TABLE IF NOT EXISTS cron_jobs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT    NOT NULL DEFAULT '',
    schedule     TEXT    NOT NULL,
    command      TEXT    NOT NULL,
    enabled      INTEGER NOT NULL DEFAULT 1,
    created_at   REAL    NOT NULL,
    UNIQUE(user_id, schedule, command)
);

CREATE TABLE IF NOT EXISTS ftp_accounts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    username     TEXT    NOT NULL,
    password     TEXT    NOT NULL DEFAULT '',
    created_at   REAL    NOT NULL,
    UNIQUE(user_id, username)
);

CREATE TABLE IF NOT EXISTS backups (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind         TEXT    NOT NULL,              -- database | webroot
    target       TEXT    NOT NULL,              -- db name or domain
    path         TEXT    NOT NULL,              -- driver-local file path
    size         INTEGER NOT NULL DEFAULT 0,
    created_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS server_ips (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ip           TEXT    NOT NULL UNIQUE,
    note         TEXT    NOT NULL DEFAULT '',
    kind         TEXT    NOT NULL DEFAULT 'shared',  -- shared | dedicated
    assigned_to  INTEGER NOT NULL DEFAULT 0,     -- users.id or 0 (no FK: 0 = unassigned)
    created_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_schedules (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind         TEXT    NOT NULL,              -- database | webroot
    target       TEXT    NOT NULL,              -- db name or domain
    interval_min INTEGER NOT NULL DEFAULT 60,
    enabled      INTEGER NOT NULL DEFAULT 1,
    last_run     REAL    NOT NULL DEFAULT 0,
    next_run     REAL    NOT NULL DEFAULT 0,
    created_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS dns_records (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    domain       TEXT    NOT NULL,
    name         TEXT    NOT NULL,
    type         TEXT    NOT NULL,
    value        TEXT    NOT NULL DEFAULT '',
    ttl          INTEGER NOT NULL DEFAULT 3600,
    priority     INTEGER NOT NULL DEFAULT 0,
    created_at   REAL    NOT NULL,
    UNIQUE(domain, name, type, value)
);

CREATE TABLE IF NOT EXISTS api_tokens (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT    NOT NULL,
    token_prefix TEXT    NOT NULL,
    token_hash   TEXT    NOT NULL UNIQUE,
    scopes       TEXT    NOT NULL DEFAULT 'read',
    last_used_at REAL    NOT NULL DEFAULT 0,
    expires_at   REAL    NOT NULL DEFAULT 0,
    created_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS tickets (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    subject      TEXT    NOT NULL,
    status       TEXT    NOT NULL DEFAULT 'open', -- open|answered|closed
    priority     TEXT    NOT NULL DEFAULT 'normal', -- low|normal|high
    created_at   REAL    NOT NULL,
    updated_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS ticket_messages (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_id    INTEGER NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    sender_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    body         TEXT    NOT NULL,
    created_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS panel_settings (
    key          TEXT    PRIMARY KEY,
    value        TEXT    NOT NULL DEFAULT '',
    updated_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS plugins (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    slug         TEXT    NOT NULL UNIQUE,
    name         TEXT    NOT NULL,
    version      TEXT    NOT NULL DEFAULT '1.0.0',
    description  TEXT    NOT NULL DEFAULT '',
    author       TEXT    NOT NULL DEFAULT '',
    enabled      INTEGER NOT NULL DEFAULT 1,
    installed_at REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS domain_redirects (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain_id    INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    source_path  TEXT    NOT NULL DEFAULT '/',
    target_url   TEXT    NOT NULL,
    code         INTEGER NOT NULL DEFAULT 301,
    created_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS domain_pointers (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain_id    INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    alias_domain TEXT    NOT NULL UNIQUE,
    created_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS email_forwarders (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id             INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    source_address      TEXT    NOT NULL,
    destination_address TEXT    NOT NULL,
    created_at          REAL    NOT NULL,
    UNIQUE(user_id, source_address, destination_address)
);

CREATE TABLE IF NOT EXISTS email_autoresponders (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    address      TEXT    NOT NULL,
    subject      TEXT    NOT NULL,
    body         TEXT    NOT NULL,
    enabled      INTEGER NOT NULL DEFAULT 1,
    created_at   REAL    NOT NULL,
    UNIQUE(user_id, address)
);

CREATE TABLE IF NOT EXISTS managed_apps (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT    NOT NULL,
    runtime      TEXT    NOT NULL DEFAULT 'node', -- node|python|go|wordpress|static
    domain       TEXT    NOT NULL DEFAULT '',
    port         INTEGER NOT NULL DEFAULT 3000,
    repo_url     TEXT    NOT NULL DEFAULT '',
    branch       TEXT    NOT NULL DEFAULT 'main',
    start_cmd    TEXT    NOT NULL DEFAULT '',
    status       TEXT    NOT NULL DEFAULT 'stopped', -- running|stopped|deployed
    created_at   REAL    NOT NULL,
    UNIQUE(user_id, name)
);

CREATE TABLE IF NOT EXISTS ssh_keys (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    comment      TEXT    NOT NULL,
    public_key   TEXT    NOT NULL,
    key_type     TEXT    NOT NULL DEFAULT 'ssh-ed25519',
    authorized   INTEGER NOT NULL DEFAULT 1,
    created_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS multi_servers (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    ip           TEXT    NOT NULL UNIQUE,
    port         INTEGER NOT NULL DEFAULT 8000,
    username     TEXT    NOT NULL DEFAULT 'admin',
    use_ssl      INTEGER NOT NULL DEFAULT 1,
    status       TEXT    NOT NULL DEFAULT 'active',
    created_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS protected_dirs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain       TEXT    NOT NULL,
    rel_path     TEXT    NOT NULL,
    auth_user    TEXT    NOT NULL,
    pass_hash    TEXT    NOT NULL,
    created_at   REAL    NOT NULL,
    UNIQUE(user_id, domain, rel_path)
);

CREATE TABLE IF NOT EXISTS hotlink_rules (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain       TEXT    NOT NULL UNIQUE,
    enabled      INTEGER NOT NULL DEFAULT 0,
    allow_blank  INTEGER NOT NULL DEFAULT 1,
    allowed_hosts TEXT   NOT NULL DEFAULT '',
    extensions   TEXT    NOT NULL DEFAULT 'jpg,jpeg,png,gif,svg',
    redirect_url TEXT    NOT NULL DEFAULT '',
    updated_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS mime_types (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    mime_type    TEXT    NOT NULL,
    extensions   TEXT    NOT NULL,
    created_at   REAL    NOT NULL,
    UNIQUE(user_id, mime_type)
);

CREATE TABLE IF NOT EXISTS mail_catchall (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    domain       TEXT    NOT NULL UNIQUE,
    mode         TEXT    NOT NULL DEFAULT 'fail', -- fail|ignore|forward
    target_email TEXT    NOT NULL DEFAULT '',
    updated_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS mail_vacations (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    address      TEXT    NOT NULL UNIQUE,
    subject      TEXT    NOT NULL,
    body         TEXT    NOT NULL,
    start_date   TEXT    NOT NULL DEFAULT '',
    end_date     TEXT    NOT NULL DEFAULT '',
    created_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS mail_spam_filters (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    filter_type  TEXT    NOT NULL, -- email|domain|word|size_kb
    value        TEXT    NOT NULL,
    action       TEXT    NOT NULL DEFAULT 'spambox', -- drop|spambox
    created_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS modsec_skips (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id      TEXT    NOT NULL UNIQUE,
    comment      TEXT    NOT NULL DEFAULT '',
    created_at   REAL    NOT NULL
);

CREATE TABLE IF NOT EXISTS login_keys (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key_name     TEXT    NOT NULL,
    key_hash     TEXT    NOT NULL,
    allow_cmds   TEXT    NOT NULL DEFAULT 'ALL',
    expires_at   REAL    NOT NULL DEFAULT 0,
    created_at   REAL    NOT NULL,
    UNIQUE(user_id, key_name)
);
"""


def connect() -> sqlite3.Connection:
    """Open a connection to the panel database with sane defaults."""
    conn = sqlite3.connect(config.DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db() -> None:
    """Create tables, run lightweight migrations, seed the default admin."""
    with connect() as conn:
        conn.executescript(_SCHEMA)
        _migrate(conn)
        conn.commit()
        _seed_admin(conn)


def _migrate(conn: sqlite3.Connection) -> None:
    """Additive schema migrations for databases created by older versions.

    Every migration is idempotent (check-then-ALTER) and never drops data.
    """
    # users: package link, reseller parent scope, assigned IP.
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()}
    if cols:
        if "package_id" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN package_id INTEGER REFERENCES packages(id)")
        if "parent_id" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN parent_id INTEGER REFERENCES users(id)")
        if "assigned_ip" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN assigned_ip TEXT NOT NULL DEFAULT ''")
        if "totp_secret" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT ''")
        if "totp_enabled" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0")
        if "totp_recovery_hashes" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN totp_recovery_hashes TEXT NOT NULL DEFAULT ''")
        if "comments" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN comments TEXT NOT NULL DEFAULT ''")
        if "ns1" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN ns1 TEXT NOT NULL DEFAULT 'ns1.hostpanel.local'")
        if "ns2" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN ns2 TEXT NOT NULL DEFAULT 'ns2.hostpanel.local'")
        if "daily_email_limit" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN daily_email_limit INTEGER NOT NULL DEFAULT 1000")
        if "limits_json" not in cols:
            conn.execute("ALTER TABLE users ADD COLUMN limits_json TEXT NOT NULL DEFAULT '{}'")

    # packages: reseller-level totals (max managed users, bandwidth MB).
    pcols = {r["name"] for r in conn.execute("PRAGMA table_info(packages)").fetchall()}
    if pcols:
        if "max_users" not in pcols:
            conn.execute("ALTER TABLE packages ADD COLUMN max_users INTEGER NOT NULL DEFAULT 0")
        if "bandwidth_mb" not in pcols:
            conn.execute("ALTER TABLE packages ADD COLUMN bandwidth_mb INTEGER NOT NULL DEFAULT 0")

    # domains: custom_nginx directives
    dcols = {r["name"] for r in conn.execute("PRAGMA table_info(domains)").fetchall()}
    if dcols and "custom_nginx" not in dcols:
        conn.execute("ALTER TABLE domains ADD COLUMN custom_nginx TEXT NOT NULL DEFAULT ''")

    # sessions: impersonation support.
    scols = {r["name"] for r in conn.execute("PRAGMA table_info(sessions)").fetchall()}
    if scols:
        if "impersonator_id" not in scols:
            conn.execute("ALTER TABLE sessions ADD COLUMN impersonator_id INTEGER NOT NULL DEFAULT 0")
        if "return_session_id" not in scols:
            conn.execute("ALTER TABLE sessions ADD COLUMN return_session_id TEXT NOT NULL DEFAULT ''")


def _seed_admin(conn: sqlite3.Connection) -> None:
    """Ensure an admin account exists. Password comes from env on first run."""
    import os
    import time
    from .security import hash_password

    cur = conn.execute("SELECT COUNT(*) AS c FROM users WHERE role='admin'")
    if cur.fetchone()["c"]:
        return
    username = os.getenv("HP_ADMIN_USER", "admin")
    password = os.getenv("HP_ADMIN_PASS", "admin")
    conn.execute(
        "INSERT INTO users (username, password_hash, role, email, active, created_at)"
        " VALUES (?, ?, 'admin', '', 1, ?)",
        (username, hash_password(password), time.time()),
    )
    conn.commit()


def iter_rows(cursor: sqlite3.Cursor) -> Iterator[sqlite3.Row]:
    return iter(cursor.fetchall())
