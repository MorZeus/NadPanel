"""Development / simulation driver.

Implements the SysOps interface entirely in the local data directory so the
panel can be developed and tested on any OS (including Windows) without a
real hosting stack. State lives under ``data/simulated/``.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .. import config, security
from .base import SysOps, ServiceStatus, BackupInfo

SIM_DIR = config.DATA_DIR / "simulated"


def _ensure_sim() -> Path:
    SIM_DIR.mkdir(parents=True, exist_ok=True)
    return SIM_DIR


def _load_json(name: str) -> dict:
    path = _ensure_sim() / name
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return {}
    return {}


def _save_json(name: str, data: dict) -> None:
    path = _ensure_sim() / name
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def _safe_name(name: str) -> str:
    """Guard against path traversal / invalid characters in simulated paths."""
    if not re.match(r"^[a-z0-9_.@-]{1,64}$", name or ""):
        raise ValueError(f"invalid name: {name!r}")
    return name


class DevSysOps(SysOps):
    # --- Linux accounts (simulated as a passwd file) ---------------------
    def _passwd_path(self) -> Path:
        return _ensure_sim() / "passwd.json"

    def user_exists(self, username: str) -> bool:
        _safe_name(username)
        users = _load_json("passwd.json")
        return username in users

    def create_user(self, username: str, password: str, shell: str = "/bin/false") -> None:
        _safe_name(username)
        users = _load_json("passwd.json")
        if username in users:
            raise ValueError(f"user already exists: {username}")
        users[username] = {"password": security.hash_password(password), "shell": shell}
        _save_json("passwd.json", users)

    def delete_user(self, username: str) -> None:
        _safe_name(username)
        users = _load_json("passwd.json")
        users.pop(username, None)
        _save_json("passwd.json", users)

    def set_user_password(self, username: str, password: str) -> None:
        _safe_name(username)
        users = _load_json("passwd.json")
        if username not in users:
            raise ValueError(f"user not found: {username}")
        users[username]["password"] = security.hash_password(password)
        _save_json("passwd.json", users)

    # --- Web roots / vhosts --------------------------------------------
    def ensure_webroot(self, domain: str) -> str:
        _safe_name(domain)
        root = _ensure_sim() / "www" / domain / "public_html"
        root.mkdir(parents=True, exist_ok=True)
        return str(root)

    def remove_webroot(self, domain: str) -> None:
        _safe_name(domain)
        root = _ensure_sim() / "www" / domain
        if root.exists():
            _rmtree(root)

    def write_vhost(self, domain: str, config_text: str) -> None:
        _safe_name(domain)
        vdir = _ensure_sim() / "vhosts"
        vdir.mkdir(parents=True, exist_ok=True)
        (vdir / f"{domain}.conf").write_text(config_text, encoding="utf-8")

    def remove_vhost(self, domain: str) -> None:
        _safe_name(domain)
        path = _ensure_sim() / "vhosts" / f"{domain}.conf"
        if path.exists():
            path.unlink()

    def reload_webserver(self) -> None:
        # Simulated: nothing to reload.
        return None

    # --- Databases -------------------------------------------------------
    def create_database(self, name: str, db_user: str, db_password: str) -> None:
        _safe_name(name)
        dbs = _load_json("databases.json")
        dbs[name] = {"user": db_user, "password": db_password}
        _save_json("databases.json", dbs)

    def drop_database(self, name: str) -> None:
        _safe_name(name)
        dbs = _load_json("databases.json")
        dbs.pop(name, None)
        _save_json("databases.json", dbs)

    # --- Mail --------------------------------------------------------------
    def create_mailbox(self, address: str, password: str, quota_mb: int = 0) -> None:
        mailboxes = _load_json("mailboxes.json")
        mailboxes[address.lower()] = {"password": security.hash_password(password), "quota_mb": quota_mb}
        _save_json("mailboxes.json", mailboxes)

    def remove_mailbox(self, address: str) -> None:
        mailboxes = _load_json("mailboxes.json")
        mailboxes.pop(address.lower(), None)
        _save_json("mailboxes.json", mailboxes)

    # --- SSL certificates (simulated placeholder files) ------------------------
    def _ssl_dir(self, domain: str) -> Path:
        _safe_name(domain)
        d = _ensure_sim() / "ssl" / domain
        d.mkdir(parents=True, exist_ok=True)
        return d

    def issue_selfsigned_cert(self, domain: str) -> tuple[str, str]:
        d = self._ssl_dir(domain)
        cert = d / "fullchain.pem"
        key = d / "privkey.pem"
        cert.write_text(f"# simulated self-signed cert for {domain}\n", encoding="utf-8")
        key.write_text(f"# simulated private key for {domain}\n", encoding="utf-8")
        return str(cert), str(key)

    def issue_letsencrypt_cert(self, domain: str, email: str) -> tuple[str, str]:
        # Simulated: LE cannot be validated in dev mode.
        raise ValueError("Let's Encrypt در حالت dev شبیه‌سازی نشده است؛ از self-signed استفاده کنید.")

    def remove_certs(self, domain: str) -> None:
        _safe_name(domain)
        d = _ensure_sim() / "ssl" / domain
        if d.exists():
            _rmtree(d)

    # --- Backups (simulated, stored under data/simulated/backups) --------------
    def _backup_dir(self) -> Path:
        d = _ensure_sim() / "backups"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def backup_database(self, name: str) -> BackupInfo:
        _safe_name(name)
        import time as _t
        path = self._backup_dir() / f"{name}_{int(_t.time())}.sql"
        # Simulated dump: record what would be dumped.
        dbs = _load_json("databases.json")
        content = f"-- simulated dump of database {name}\n-- exists: {name in dbs}\n"
        path.write_text(content, encoding="utf-8")
        return BackupInfo(kind="database", target=name, path=str(path),
                          size=path.stat().st_size, created_at=_t.time())

    def backup_webroot(self, domain: str) -> BackupInfo:
        _safe_name(domain)
        import time as _t
        import shutil
        base = self._backup_dir() / f"{domain}_{int(_t.time())}.webroot"
        root = _ensure_sim() / "www" / domain
        if root.is_dir():
            # make_archive appends the extension itself.
            base = Path(shutil.make_archive(str(base), "zip", root_dir=str(root)))
        else:
            base.write_text(f"-- empty webroot for {domain}\n", encoding="utf-8")
        return BackupInfo(kind="webroot", target=domain, path=str(base),
                          size=base.stat().st_size, created_at=_t.time())

    def read_backup(self, path: str) -> bytes:
        p = self._check_backup_path(path)
        return p.read_bytes()

    def remove_backup(self, path: str) -> None:
        p = self._check_backup_path(path)
        p.unlink(missing_ok=True)

    def _check_backup_path(self, path: str) -> Path:
        """Ensure a backup path stays inside the simulated backups dir."""
        p = Path(path).resolve()
        base = self._backup_dir().resolve()
        if p.parent != base or not re.match(r"^[A-Za-z0-9_.@-]{1,120}$", p.name):
            raise ValueError(f"invalid backup path: {path!r}")
        return p

    # --- Services --------------------------------------------------------------
    def service_status(self, name: str) -> ServiceStatus:
        return ServiceStatus(name=name, running=True, detail="simulated")

    def restart_service(self, name: str) -> None:
        return None

    # --- Security & Server Hardening (simulated) -------------------------------
    def _sec_file(self) -> Path:
        p = _ensure_sim() / "security_state.json"
        if not p.exists():
            import json
            p.write_text(json.dumps({
                "ufw_active": True,
                "ufw_rules": [
                    {"num": 1, "rule": "22/tcp ALLOW IN Anywhere"},
                    {"num": 2, "rule": "80/tcp ALLOW IN Anywhere"},
                    {"num": 3, "rule": "443/tcp ALLOW IN Anywhere"},
                ],
                "fail2ban_jails": [
                    {"jail": "sshd", "banned": ["203.0.113.45"]},
                ],
                "ssh": {"permit_root": "prohibit-password", "max_auth_tries": "4"},
                "sysctl": {"tcp_syncookies": "1", "rp_filter": "1"},
                "apparmor": "active",
            }), encoding="utf-8")
        return p

    def _read_sec(self) -> dict:
        import json
        return json.loads(self._sec_file().read_text(encoding="utf-8"))

    def _write_sec(self, data: dict) -> None:
        import json
        self._sec_file().write_text(json.dumps(data, indent=2), encoding="utf-8")

    def security_overview(self) -> dict:
        return self._read_sec()

    def firewall_allow(self, port: int, proto: str = "tcp", source_ip: str = "") -> None:
        if not (1 <= int(port) <= 65535) or proto not in ("tcp", "udp"):
            raise ValueError("invalid port or protocol")
        data = self._read_sec()
        next_num = max((r["num"] for r in data["ufw_rules"]), default=0) + 1
        src = source_ip.strip() or "Anywhere"
        data["ufw_rules"].append({"num": next_num, "rule": f"{int(port)}/{proto} ALLOW IN {src}"})
        self._write_sec(data)

    def firewall_deny_ip(self, ip: str) -> None:
        import ipaddress
        ipaddress.ip_address(ip.strip())
        data = self._read_sec()
        next_num = max((r["num"] for r in data["ufw_rules"]), default=0) + 1
        data["ufw_rules"].append({"num": next_num, "rule": f"Anywhere DENY IN {ip.strip()}"})
        self._write_sec(data)

    def firewall_delete_rule(self, rule_num: int) -> None:
        data = self._read_sec()
        data["ufw_rules"] = [r for r in data["ufw_rules"] if r["num"] != int(rule_num)]
        self._write_sec(data)

    def fail2ban_unban(self, jail: str, ip: str) -> None:
        import ipaddress
        ipaddress.ip_address(ip.strip())
        data = self._read_sec()
        for j in data["fail2ban_jails"]:
            if j["jail"] == jail and ip.strip() in j["banned"]:
                j["banned"].remove(ip.strip())
        self._write_sec(data)

    def apply_server_hardening(self) -> list[str]:
        data = self._read_sec()
        data["ufw_active"] = True
        data["ssh"] = {"permit_root": "prohibit-password", "max_auth_tries": "4"}
        data["sysctl"] = {"tcp_syncookies": "1", "rp_filter": "1"}
        self._write_sec(data)
        return ["ufw: enabled", "sysctl: hardened", "sshd: hardened (PermitRootLogin prohibit-password)"]

    # --- OS Patch & Update Management (simulated) ------------------------------
    def _upd_file(self) -> Path:
        p = _ensure_sim() / "updates_state.json"
        if not p.exists():
            import json
            p.write_text(json.dumps({
                "unattended_enabled": False,
                "reboot_required": False,
                "upgradable": [
                    {"package": "openssl", "current_version": "3.0.2-0ubuntu1.14", "new_version": "3.0.2-0ubuntu1.15", "is_security": True},
                    {"package": "nginx-core", "current_version": "1.18.0-6ubuntu14.4", "new_version": "1.18.0-6ubuntu14.5", "is_security": True},
                    {"package": "curl", "current_version": "7.81.0-1ubuntu1.15", "new_version": "7.81.0-1ubuntu1.16", "is_security": False},
                ],
            }), encoding="utf-8")
        return p

    def system_updates_status(self) -> dict:
        import json
        data = json.loads(self._upd_file().read_text(encoding="utf-8"))
        upg = data.get("upgradable", [])
        return {
            "unattended_enabled": bool(data.get("unattended_enabled", False)),
            "reboot_required": bool(data.get("reboot_required", False)),
            "upgradable": upg,
            "security_count": sum(1 for u in upg if u.get("is_security")),
            "total_count": len(upg),
        }

    def apply_system_updates(self, security_only: bool = True) -> dict:
        import json
        data = json.loads(self._upd_file().read_text(encoding="utf-8"))
        upg = data.get("upgradable", [])
        if security_only:
            applied = [u["package"] for u in upg if u.get("is_security")]
            data["upgradable"] = [u for u in upg if not u.get("is_security")]
        else:
            applied = [u["package"] for u in upg]
            data["upgradable"] = []
        self._upd_file().write_text(json.dumps(data, indent=2), encoding="utf-8")
        return {"applied": applied, "count": len(applied), "security_only": security_only}

    def enable_unattended_upgrades(self) -> None:
        import json
        data = json.loads(self._upd_file().read_text(encoding="utf-8"))
        data["unattended_enabled"] = True
        self._upd_file().write_text(json.dumps(data, indent=2), encoding="utf-8")

    # --- Admin System Tools (simulated) ----------------------------------------
    def system_info(self) -> dict:
        return {
            "hostname": "hostpanel-dev",
            "os": "Ubuntu 22.04.5 LTS (simulated)",
            "kernel": "5.15.0-generic",
            "uptime": "up 12 days, 4 hours",
            "cpu_cores": 4,
            "load_avg": "0.18 0.22 0.19",
            "ram_total_mb": 8192,
            "ram_used_mb": 2150,
            "disk_total_gb": 100,
            "disk_used_gb": 24,
        }

    def list_processes(self) -> list[dict]:
        return [
            {"pid": 101, "user": "root", "cpu": "0.2", "mem": "1.1", "command": "nginx: master"},
            {"pid": 204, "user": "mysql", "cpu": "1.4", "mem": "8.2", "command": "mariadbd"},
            {"pid": 312, "user": "www-data", "cpu": "0.5", "mem": "2.0", "command": "php-fpm8.1"},
        ]

    def kill_process(self, pid: int) -> None:
        if int(pid) <= 1:
            raise ValueError("cannot kill PID <= 1")

    def service_action(self, name: str, action: str) -> None:
        if action not in ("start", "stop", "restart", "reload"):
            raise ValueError(f"invalid action: {action}")

    _SIM_CONFIGS = ("nginx.conf", "php.ini", "exim4.conf")

    def read_config_file(self, key: str) -> str:
        if key not in self._SIM_CONFIGS:
            raise ValueError(f"disallowed config key: {key}")
        p = _ensure_sim() / f"cfg_{key}"
        if not p.exists():
            p.write_text(f"# Simulated {key}\nworker_processes auto;\n", encoding="utf-8")
        return p.read_text(encoding="utf-8")

    def write_config_file(self, key: str, content: str) -> None:
        if key not in self._SIM_CONFIGS:
            raise ValueError(f"disallowed config key: {key}")
        p = _ensure_sim() / f"cfg_{key}"
        p.write_text(content, encoding="utf-8")

    # --- Mail Queue & Backup Restore (simulated) -------------------------------
    def mail_queue(self) -> list[dict]:
        return [
            {"id": "1qTest-0001", "age": "2m", "size": "4.2K", "sender": "noreply@example.com", "recipient": "user@test.local"},
        ]

    def flush_mail_queue(self) -> None:
        return None

    def restore_backup(self, kind: str, target: str, path: str) -> None:
        p = self._check_backup_path(path)
        if not p.is_file():
            raise FileNotFoundError(f"backup not found: {path}")
        if kind == "webroot":
            root = _ensure_sim() / "www" / target
            root.mkdir(parents=True, exist_ok=True)
            if p.suffix == ".zip":
                import shutil
                shutil.unpack_archive(str(p), str(root), "zip")

    # --- Live Logs (simulated) -------------------------------------------------
    _SIM_LOGS = ("nginx_access", "nginx_error", "php_fpm", "exim", "auth", "panel")

    def tail_log(self, log_key: str, lines: int = 80) -> str:
        if log_key not in self._SIM_LOGS:
            raise ValueError(f"disallowed log key: {log_key}")
        return f"[simulated {log_key}] 2026-12-29 12:00:00 OK (last {int(lines)} lines)\n"

    # --- System Backup & Admin Console (simulated) ----------------------------
    def run_system_backup(self) -> dict:
        import time as _t
        p = self._backup_dir() / f"system_{int(_t.time())}.tar.gz"
        p.write_text("-- simulated system backup (/etc, nginx, mariadb)\n", encoding="utf-8")
        return {"path": str(p), "size": p.stat().st_size}

    def run_admin_console(self, command: str) -> str:
        cmd = (command or "").strip()
        if not cmd:
            return ""
        return f"$ {cmd}\n[simulated] executed cleanly on hostpanel-dev\n"


def _rmtree(path: Path) -> None:
    import shutil
    shutil.rmtree(path, ignore_errors=True)
