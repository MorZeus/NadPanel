"""Pure-Python RFC 6238 TOTP (2FA) and recovery-code utilities."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote


def generate_secret() -> str:
    """Return a random 160-bit Base32 secret (compatible with Google Authenticator / Authy)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _totp_at(secret: str, counter: int, digits: int = 6) -> str:
    padded = secret.strip().upper() + "=" * ((8 - len(secret.strip()) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits)


def verify_totp(secret: str, code: str, window: int = 1, period: int = 30) -> bool:
    """Verify a 6-digit TOTP code with +/- window step tolerance."""
    cleaned = (code or "").strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6 or not secret:
        return False
    now_counter = int(time.time() // period)
    for delta in range(-window, window + 1):
        try:
            expected = _totp_at(secret, now_counter + delta)
        except Exception:
            return False
        if hmac.compare_digest(expected, cleaned):
            return True
    return False


def provisioning_uri(secret: str, username: str, issuer: str = "NadPanel") -> str:
    """Build an otpauth://totp/... URI for authenticator apps."""
    label = quote(f"{issuer}:{username}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def generate_recovery_codes(count: int = 8) -> list[str]:
    """Generate human-readable one-time recovery codes."""
    return [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(count)]


def hash_recovery_code(code: str) -> str:
    normalized = (code or "").strip().upper().replace(" ", "")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()
