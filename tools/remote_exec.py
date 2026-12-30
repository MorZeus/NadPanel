"""Generic remote command runner via paramiko.

Prefers key-based auth (the workstation key was installed on the target);
falls back to password from HP_SSH_PASS if key auth is unavailable.

Usage:
  python tools/remote_exec.py --host 192.168.100.137 --user netadmin --cmd "uname -a"
  python tools/remote_exec.py --host 192.168.100.137 --user netadmin --script tools/inspect_server.sh
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import paramiko


def build_client(host: str, user: str, password: str | None) -> paramiko.SSHClient:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs: dict = dict(hostname=host, port=22, username=user, timeout=20, allow_agent=False)
    # Try key auth first (default identity files).
    try:
        client.connect(look_for_keys=True, **kwargs)
        return client
    except paramiko.ssh_exception.AuthenticationException:
        pass
    if password:
        client.connect(password=password, **kwargs)
        return client
    raise SystemExit("Key auth failed and no password provided (HP_SSH_PASS).")


def posix_quote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def main() -> int:
    # Windows consoles default to cp1252; force UTF-8 output so remote text
    # with any Unicode never crashes the runner.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.100.137")
    ap.add_argument("--user", default="netadmin")
    ap.add_argument("--cmd", default=None)
    ap.add_argument("--script", default=None)
    ap.add_argument("--sudo", action="store_true")
    ap.add_argument("--timeout", type=int, default=60)
    args = ap.parse_args()

    password = os.getenv("HP_SSH_PASS") or None
    client = build_client(args.host, args.user, password)

    if args.script:
        text = Path(args.script).read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n")
        command = "bash -s"
        stdin_data = text
    elif args.cmd:
        command = args.cmd
        stdin_data = None
    else:
        ap.error("provide --cmd or --script")
        return 2

    transport = client.get_transport()
    channel = transport.open_session()
    channel.settimeout(args.timeout)
    if args.sudo:
        channel.exec_command(f"sudo -n -- {command}")
    else:
        channel.exec_command(command)

    if stdin_data is not None:
        channel.sendall(stdin_data.encode("utf-8"))
        channel.shutdown_write()

    chunks: list[str] = []
    while True:
        if channel.recv_ready():
            chunks.append(channel.recv(65536).decode(errors="replace"))
        if channel.recv_stderr_ready():
            chunks.append(channel.recv_stderr(65536).decode(errors="replace"))
        if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
            break
        if channel.closed:
            break

    sys.stdout.write("".join(chunks))
    exit_code = channel.recv_exit_status() if channel.exit_status_ready() else -1
    client.close()
    if exit_code != 0:
        sys.stderr.write(f"[exit={exit_code}]\n")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
