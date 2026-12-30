"""One-time helper: install this workstation's SSH public key onto a target
host so subsequent connections are passwordless.

Reads credentials from environment variables (never hard-coded):
  HP_SSH_HOST, HP_SSH_USER, HP_SSH_PASS, HP_SSH_PUBKEY

Usage (PowerShell):
  $env:HP_SSH_PASS='...'; python tools/ssh_setup.py
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import paramiko

HOST = os.getenv("HP_SSH_HOST", "192.168.100.137")
USER = os.getenv("HP_SSH_USER", "netadmin")
PASSWORD = os.getenv("HP_SSH_PASS", "")
PUBKEY_PATH = Path.home() / ".ssh" / "id_ed25519.pub"


def main() -> int:
    if not PASSWORD:
        print("ERROR: set HP_SSH_PASS environment variable.", file=sys.stderr)
        return 2
    if not PUBKEY_PATH.exists():
        print(f"ERROR: public key not found at {PUBKEY_PATH}", file=sys.stderr)
        return 2

    pubkey = PUBKEY_PATH.read_text(encoding="utf-8").strip()

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            hostname=HOST,
            port=22,
            username=USER,
            password=PASSWORD,
            timeout=15,
            look_for_keys=False,
            allow_agent=False,
        )
    except Exception as exc:  # noqa: BLE001 - surface connection errors
        print(f"CONNECT FAILED: {exc}", file=sys.stderr)
        return 1

    # Ensure .ssh exists and append the key (idempotent).
    cmd = (
        "mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys "
        f"&& chmod 600 ~/.ssh/authorized_keys && "
        f"grep -qF '{pubkey[:40]}' ~/.ssh/authorized_keys || "
        f"echo '{pubkey}' >> ~/.ssh/authorized_keys && "
        "echo KEY_INSTALLED && "
        "grep PRETTY /etc/os-release && uname -r && "
        "sudo -n true 2>/dev/null && echo SUDO_NOPASSWD || echo SUDO_NEEDS_PASS"
    )
    stdin, stdout, stderr = client.exec_command(cmd, timeout=30)
    out = stdout.read().decode(errors="replace").strip()
    err = stderr.read().decode(errors="replace").strip()
    print(out)
    if err:
        print(f"[stderr] {err}", file=sys.stderr)
    client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
