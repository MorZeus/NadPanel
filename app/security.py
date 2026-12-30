"""Security primitives: password hashing and strict input validation.

Validation uses compiled regexes and rejects anything that is not a valid
identifier for Linux usernames, domain names, database names, or email
addresses. This is the first line of defence against injection.
"""
from __future__ import annotations

import re

import bcrypt

# --- Validation patterns -------------------------------------------------
# Linux usernames: lower-case, digits, underscore/hyphen, must start with a
# letter. Kept conservative to stay safe as a system account name.
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")

# A single DNS label or a full domain. Deliberately strict: no spaces, no
# shell metacharacters, no leading/trailing dots.
_DOMAIN_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN_RE = re.compile(rf"^{_DOMAIN_LABEL}(\.{_DOMAIN_LABEL})+$")

# MySQL/MariaDB identifiers: letters, digits, underscore, up to 64 chars and
# must not be a reserved word (checked separately at call sites if needed).
DBNAME_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class ValidationError(ValueError):
    """Raised when user-supplied input fails validation."""


def is_valid_username(value: str) -> bool:
    return bool(USERNAME_RE.match(value or ""))


def is_valid_domain(value: str) -> bool:
    return bool(DOMAIN_RE.match((value or "").lower().strip(".")))


def is_valid_dbname(value: str) -> bool:
    return bool(DBNAME_RE.match(value or ""))


def is_valid_email(value: str) -> bool:
    return bool(EMAIL_RE.match(value or ""))


def require_validator(ok: bool, message: str) -> None:
    if not ok:
        raise ValidationError(message)


# --- Password hashing ----------------------------------------------------
def hash_password(plain: str) -> str:
    """Return a bcrypt hash. bcrypt handles the salt internally."""
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode()


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except (ValueError, TypeError):
        return False
