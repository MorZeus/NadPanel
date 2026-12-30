"""Central configuration for HostPanel.

Values can be overridden with environment variables prefixed with `HP_`.
Paths are resolved relative to the project root so the app is portable
between the dev workstation (Windows) and the production server (Ubuntu).
"""
from __future__ import annotations

import os
from pathlib import Path

# Project root = parent of the `app` package directory.
ROOT_DIR: Path = Path(__file__).resolve().parent.parent
DATA_DIR: Path = ROOT_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

APP_NAME = os.getenv("HP_NAME", "NadPanel")
APP_VERSION = "0.1.0"

# SQLite database file for panel state.
DB_PATH: Path = DATA_DIR / "panel.db"

# Secret used to sign session cookies / CSRF tokens. In production this
# MUST be a stable, high-entropy value provided via the environment.
SECRET_KEY: str = os.getenv("HP_SECRET_KEY", "change-me-in-production")

# Session lifetime (seconds). Default: 8 hours.
SESSION_TTL: int = int(os.getenv("HP_SESSION_TTL", str(8 * 3600)))

# Login brute-force protection.
LOGIN_MAX_ATTEMPTS: int = int(os.getenv("HP_LOGIN_MAX_ATTEMPTS", "3"))
LOGIN_LOCKOUT_SECONDS: int = int(os.getenv("HP_LOGIN_LOCKOUT", "900"))

# Where tenant web roots live on the production server. On the dev box we
# keep everything under DATA_DIR so nothing touches the real filesystem.
TENANTS_DIR: Path = Path(os.getenv("HP_TENANTS_DIR", str(DATA_DIR / "tenants")))

# Server connection (used by the privileged helper, Phase 1+).
SERVER_SSH_HOST = os.getenv("HP_SERVER_HOST", "192.168.100.120")
SERVER_SSH_USER = os.getenv("HP_SERVER_USER", "houshmand")

# Which sysops driver to use: "dev" (simulate locally) or "ssh" (real host).
SYSOPS_MODE: str = os.getenv("HP_SYSOPS_MODE", "dev").strip().lower()

# SSH credentials for the "ssh" driver. Password is read from the environment
# at call time and never stored on disk.
SSH_HOST = os.getenv("HP_SSH_HOST", "192.168.100.137")
SSH_USER = os.getenv("HP_SSH_USER", "netadmin")
