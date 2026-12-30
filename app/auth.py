"""Authentication, session management, RBAC and audit logging.

Sessions are server-side (stored in SQLite) so they can be revoked and
audited. Password verification uses bcrypt. Login attempts are rate-limited
with a per-account lockout to slow brute-force attacks.
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Optional

from . import config, database, security


@dataclass
class Principal:
    """The authenticated identity attached to a request."""
    id: int
    username: str
    role: str  # admin | reseller | user
    # Impersonation context (0/'' when not impersonating):
    impersonator_id: int = 0
    return_session_id: str = ""

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def is_reseller(self) -> bool:
        return self.role == "reseller"

    @property
    def is_impersonation(self) -> bool:
        return self.impersonator_id > 0


# --- Password / login ----------------------------------------------------
def authenticate(username: str, password: str, ip: str = "") -> Optional[Principal]:
    """Verify credentials, enforcing lockout. Returns None on failure."""
    now = time.time()
    with database.connect() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)
        ).fetchone()
        if row is None:
            # Constant-ish time: still hash to avoid user enumeration timing.
            security.verify_password(password, "$2b$12$invalidinvalidinvalidinvalidinvalidinvalidinvalidinvalidin")
            return None

        if not row["active"]:
            return None

        # Lockout check.
        if row["locked_until"] and row["locked_until"] > now:
            return None

        if not security.verify_password(password, row["password_hash"]):
            _register_failed_login(conn, row["id"])
            return None

        # Success: reset counters.
        conn.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?",
            (row["id"],),
        )
        conn.commit()
        return Principal(id=row["id"], username=row["username"], role=row["role"])


def _register_failed_login(conn, user_id: int) -> None:
    row = conn.execute("SELECT failed_attempts FROM users WHERE id = ?", (user_id,)).fetchone()
    attempts = (row["failed_attempts"] if row else 0) + 1
    locked_until = 0.0
    if attempts >= config.LOGIN_MAX_ATTEMPTS:
        locked_until = time.time() + config.LOGIN_LOCKOUT_SECONDS
    conn.execute(
        "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
        (attempts, locked_until, user_id),
    )
    conn.commit()


# --- Sessions -------------------------------------------------------------
def create_session(principal: Principal, ip: str = "", user_agent: str = "") -> str:
    session_id = secrets.token_urlsafe(32)
    now = time.time()
    with database.connect() as conn:
        conn.execute(
            "INSERT INTO sessions (id, user_id, ip, user_agent, created_at, expires_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (session_id, principal.id, ip, user_agent[:256], now, now + config.SESSION_TTL),
        )
        conn.commit()
    return session_id


def get_principal_by_session(session_id: str) -> Optional[Principal]:
    if not session_id:
        return None
    now = time.time()
    with database.connect() as conn:
        row = conn.execute(
            "SELECT u.id, u.username, u.role, s.impersonator_id, s.return_session_id"
            " FROM sessions s JOIN users u ON u.id = s.user_id"
            " WHERE s.id = ? AND s.expires_at > ? AND u.active = 1",
            (session_id, now),
        ).fetchone()
        if row is None:
            return None
        return Principal(id=row["id"], username=row["username"], role=row["role"],
                         impersonator_id=row["impersonator_id"] or 0,
                         return_session_id=row["return_session_id"] or "")


def delete_session(session_id: str) -> None:
    with database.connect() as conn:
        conn.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
        conn.commit()


# --- Impersonation ("Login-as") -------------------------------------------
def start_impersonation(actor: Principal, actor_session_id: str,
                        target_user_id: int, ip: str = "", user_agent: str = "") -> Optional[str]:
    """Create a session for the target user on behalf of an actor.

    Returns the new session id, or None when the target does not exist / is
    inactive. The actor's own session is left untouched so 'return to original'
    can simply switch the cookie back.
    """
    now = time.time()
    with database.connect() as conn:
        row = conn.execute(
            "SELECT id, username FROM users WHERE id = ? AND active = 1", (target_user_id,)
        ).fetchone()
        if row is None:
            return None
        session_id = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO sessions (id, user_id, ip, user_agent, created_at, expires_at,"
            " impersonator_id, return_session_id)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (session_id, row["id"], ip, user_agent[:256], now,
             now + config.SESSION_TTL, actor.id, actor_session_id),
        )
        conn.commit()
    audit(actor.id, actor.username, "impersonate.start", f"target_id={target_user_id}", ip)
    return session_id


def end_impersonation(session_id: str) -> Optional[str]:
    """Validate an impersonation session and return the actor's session id.

    Returns None when the session is not an impersonation session or the
    original session has expired. The impersonation session is deleted.
    """
    if not session_id:
        return None
    now = time.time()
    with database.connect() as conn:
        row = conn.execute(
            "SELECT impersonator_id, return_session_id FROM sessions"
            " WHERE id = ? AND expires_at > ?", (session_id, now),
        ).fetchone()
        if row is None or not row["impersonator_id"]:
            return None
        original = row["return_session_id"]
        orig = conn.execute(
            "SELECT id FROM sessions WHERE id = ? AND expires_at > ?", (original, now)
        ).fetchone()
        conn.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
        conn.commit()
    if orig is None:
        return None
    return original


def purge_expired_sessions() -> int:
    now = time.time()
    with database.connect() as conn:
        cur = conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        conn.commit()
        return cur.rowcount


# --- Audit ----------------------------------------------------------------
def audit(user_id: Optional[int], username: str, action: str, detail: str = "", ip: str = "") -> None:
    with database.connect() as conn:
        conn.execute(
            "INSERT INTO audit_log (user_id, username, action, detail, ip, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, username, action, detail, ip, time.time()),
        )
        conn.commit()


def list_audit(limit: int = 200, action_filter: str = "") -> list[dict]:
    """Return recent audit entries, newest first, optionally filtered by action."""
    limit = max(1, min(int(limit or 200), 1000))
    with database.connect() as conn:
        if action_filter:
            rows = conn.execute(
                "SELECT * FROM audit_log WHERE action LIKE ? ORDER BY id DESC LIMIT ?",
                (f"%{action_filter}%", limit),
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


# --- Two-Factor Authentication (TOTP) ------------------------------------
def user_has_2fa(user_id: int) -> bool:
    with database.connect() as conn:
        row = conn.execute(
            "SELECT totp_enabled, totp_secret FROM users WHERE id = ?", (user_id,)
        ).fetchone()
    return bool(row and row["totp_enabled"] and row["totp_secret"])


def make_pending_2fa_token(user_id: int) -> str:
    """Create a short-lived (5 min) HMAC-signed token for step 2 of login."""
    import hashlib
    import hmac
    exp = int(time.time()) + 300
    payload = f"{user_id}:{exp}"
    sig = hmac.new(config.SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    return f"{payload}:{sig}"


def verify_pending_2fa_token(token: str) -> Optional[int]:
    import hashlib
    import hmac
    try:
        uid_s, exp_s, sig = (token or "").split(":", 2)
        uid, exp = int(uid_s), int(exp_s)
    except ValueError:
        return None
    if exp < time.time():
        return None
    payload = f"{uid}:{exp}"
    expected = hmac.new(config.SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    if not hmac.compare_digest(sig, expected):
        return None
    return uid


def enable_2fa(user_id: int, secret: str, recovery_codes: list[str]) -> None:
    import json
    from . import totp
    hashes = [totp.hash_recovery_code(c) for c in recovery_codes]
    with database.connect() as conn:
        conn.execute(
            "UPDATE users SET totp_secret = ?, totp_enabled = 1, totp_recovery_hashes = ? WHERE id = ?",
            (secret, json.dumps(hashes), user_id),
        )
        conn.commit()


def disable_2fa(user_id: int) -> None:
    with database.connect() as conn:
        conn.execute(
            "UPDATE users SET totp_secret = '', totp_enabled = 0, totp_recovery_hashes = '' WHERE id = ?",
            (user_id,),
        )
        conn.commit()


def verify_2fa_code(user_id: int, code: str) -> Optional[Principal]:
    """Verify TOTP or one-time recovery code for user_id, returning Principal on success."""
    import json
    from . import totp
    with database.connect() as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE id = ? AND active = 1", (user_id,)
        ).fetchone()
        if row is None or not row["totp_enabled"] or not row["totp_secret"]:
            return None
        if totp.verify_totp(row["totp_secret"], code):
            return Principal(id=row["id"], username=row["username"], role=row["role"])
        # Try one-time recovery codes.
        raw_hashes = row["totp_recovery_hashes"] or "[]"
        try:
            hashes = json.loads(raw_hashes)
        except ValueError:
            hashes = []
        candidate_hash = totp.hash_recovery_code(code)
        if candidate_hash in hashes:
            hashes.remove(candidate_hash)
            conn.execute(
                "UPDATE users SET totp_recovery_hashes = ? WHERE id = ?",
                (json.dumps(hashes), user_id),
            )
            conn.commit()
            return Principal(id=row["id"], username=row["username"], role=row["role"])
    return None


# --- Session Management ---------------------------------------------------
def list_user_sessions(user_id: int, current_session_id: str = "") -> list[dict]:
    now = time.time()
    with database.connect() as conn:
        rows = conn.execute(
            "SELECT id, ip, user_agent, created_at, expires_at FROM sessions"
            " WHERE user_id = ? AND expires_at > ? ORDER BY created_at DESC",
            (user_id, now),
        ).fetchall()
    return [
        {
            "id": r["id"],
            "id_short": r["id"][:10],
            "ip": r["ip"],
            "user_agent": r["user_agent"],
            "created_at": r["created_at"],
            "expires_at": r["expires_at"],
            "is_current": r["id"] == current_session_id,
        }
        for r in rows
    ]


def revoke_user_session(user_id: int, session_id: str) -> None:
    with database.connect() as conn:
        conn.execute("DELETE FROM sessions WHERE id = ? AND user_id = ?", (session_id, user_id))
        conn.commit()


def revoke_other_sessions(user_id: int, keep_session_id: str) -> int:
    with database.connect() as conn:
        cur = conn.execute(
            "DELETE FROM sessions WHERE user_id = ? AND id != ?",
            (user_id, keep_session_id),
        )
        conn.commit()
        return cur.rowcount


# --- Scoped API Tokens ----------------------------------------------------
def _hash_token(raw_token: str) -> str:
    import hashlib
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_api_token(user_id: int, name: str, scopes: str = "read", ttl_days: int = 90) -> tuple[int, str]:
    clean_name = (name or "").strip()[:64] or "api-token"
    clean_scopes = ",".join(s.strip() for s in (scopes or "read").split(",") if s.strip()) or "read"
    prefix = secrets.token_hex(4)
    raw = f"hp_{prefix}_{secrets.token_urlsafe(24)}"
    now = time.time()
    expires_at = now + (max(1, int(ttl_days)) * 86400) if ttl_days > 0 else 0.0
    with database.connect() as conn:
        cur = conn.execute(
            "INSERT INTO api_tokens (user_id, name, token_prefix, token_hash, scopes, expires_at, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (user_id, clean_name, f"hp_{prefix}", _hash_token(raw), clean_scopes, expires_at, now),
        )
        conn.commit()
        return int(cur.lastrowid), raw


def list_api_tokens(user_id: int) -> list[dict]:
    with database.connect() as conn:
        rows = conn.execute(
            "SELECT id, name, token_prefix, scopes, last_used_at, expires_at, created_at"
            " FROM api_tokens WHERE user_id = ? ORDER BY id DESC",
            (user_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def revoke_api_token(user_id: int, token_id: int) -> None:
    with database.connect() as conn:
        conn.execute("DELETE FROM api_tokens WHERE id = ? AND user_id = ?", (token_id, user_id))
        conn.commit()


def get_principal_by_api_token(raw_token: str) -> Optional[Principal]:
    if not raw_token or not raw_token.startswith("hp_"):
        return None
    now = time.time()
    thash = _hash_token(raw_token)
    with database.connect() as conn:
        row = conn.execute(
            "SELECT t.id AS tid, t.expires_at, u.id, u.username, u.role"
            " FROM api_tokens t JOIN users u ON u.id = t.user_id"
            " WHERE t.token_hash = ? AND u.active = 1",
            (thash,),
        ).fetchone()
        if row is None:
            return None
        if row["expires_at"] and row["expires_at"] < now:
            return None
        conn.execute("UPDATE api_tokens SET last_used_at = ? WHERE id = ?", (now, row["tid"]))
        conn.commit()
        return Principal(id=row["id"], username=row["username"], role=row["role"])
