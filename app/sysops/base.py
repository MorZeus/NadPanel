"""Abstract system-operations interface.

The panel never calls the OS directly; it calls these methods. Two
implementations exist:
  * ``dev``   — simulates everything in the local data dir (Windows dev).
  * ``ssh``    — runs real commands on a Linux host (test VM / production).

Keeping the interface small and explicit is what makes the panel portable
and testable without touching a real server.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class ServiceStatus:
    name: str
    running: bool
    detail: str = ""


@dataclass
class MailboxInfo:
    address: str
    quota_mb: int = 0


@dataclass
class BackupInfo:
    """Result of a backup operation (path is driver-local, e.g. on the host)."""

    kind: str          # "database" | "webroot"
    target: str        # db name or domain
    path: str          # location of the backup file
    size: int          # bytes
    created_at: float


class SysOps(ABC):
    """Operating-system adapter used by the panel services."""

    # --- Linux account management ------------------------------------
    @abstractmethod
    def user_exists(self, username: str) -> bool: ...

    @abstractmethod
    def create_user(self, username: str, password: str, shell: str = "/bin/false") -> None: ...

    @abstractmethod
    def delete_user(self, username: str) -> None: ...

    @abstractmethod
    def set_user_password(self, username: str, password: str) -> None: ...

    # --- Web roots / virtual hosts -----------------------------------
    @abstractmethod
    def ensure_webroot(self, domain: str) -> str:
        """Create (or return) the document root for a domain. Returns path."""

    @abstractmethod
    def remove_webroot(self, domain: str) -> None: ...

    @abstractmethod
    def write_vhost(self, domain: str, config_text: str) -> None:
        """Atomically install a virtual-host config and validate/reload."""

    @abstractmethod
    def remove_vhost(self, domain: str) -> None: ...

    @abstractmethod
    def reload_webserver(self) -> None: ...

    # --- Databases -----------------------------------------------------
    @abstractmethod
    def create_database(self, name: str, db_user: str, db_password: str) -> None: ...

    @abstractmethod
    def drop_database(self, name: str) -> None: ...

    # --- Mail ----------------------------------------------------------
    @abstractmethod
    def create_mailbox(self, address: str, password: str, quota_mb: int = 0) -> None: ...

    @abstractmethod
    def remove_mailbox(self, address: str) -> None: ...

    # --- SSL certificates ---------------------------------------------------
    @abstractmethod
    def issue_selfsigned_cert(self, domain: str) -> tuple[str, str]:
        """Create a self-signed cert+key for the domain. Returns (cert, key) paths."""

    @abstractmethod
    def issue_letsencrypt_cert(self, domain: str, email: str) -> tuple[str, str]:
        """Obtain a Let's Encrypt cert (webroot/standalone). Returns (cert, key) paths.

        Raises SysOpsError-like exception when issuance fails (e.g. domain does
        not resolve to this host).
        """

    @abstractmethod
    def remove_certs(self, domain: str) -> None:
        """Remove any managed certificate material for the domain."""

    # --- Backups -----------------------------------------------------------
    # The driver decides WHERE backups live (local data dir in dev mode,
    # /var/backups/hostpanel on the host in ssh mode) and returns the path
    # in BackupInfo; the panel stores that path in its DB.
    @abstractmethod
    def backup_database(self, name: str) -> BackupInfo:
        """Dump database `name`. Returns BackupInfo."""

    @abstractmethod
    def backup_webroot(self, domain: str) -> BackupInfo:
        """Archive the domain webroot. Returns BackupInfo."""

    @abstractmethod
    def read_backup(self, path: str) -> bytes:
        """Read backup file contents (for download)."""

    @abstractmethod
    def remove_backup(self, path: str) -> None:
        """Delete a backup file."""

    # --- Services --------------------------------------------------------
    @abstractmethod
    def service_status(self, name: str) -> ServiceStatus: ...

    @abstractmethod
    def restart_service(self, name: str) -> None: ...

    # --- Security & Server Hardening -------------------------------------
    @abstractmethod
    def security_overview(self) -> dict: ...

    @abstractmethod
    def firewall_allow(self, port: int, proto: str = "tcp", source_ip: str = "") -> None: ...

    @abstractmethod
    def firewall_deny_ip(self, ip: str) -> None: ...

    @abstractmethod
    def firewall_delete_rule(self, rule_num: int) -> None: ...

    @abstractmethod
    def fail2ban_unban(self, jail: str, ip: str) -> None: ...

    @abstractmethod
    def apply_server_hardening(self) -> list[str]: ...

    # --- OS Patch & Update Management ------------------------------------
    @abstractmethod
    def system_updates_status(self) -> dict: ...

    @abstractmethod
    def apply_system_updates(self, security_only: bool = True) -> dict: ...

    @abstractmethod
    def enable_unattended_upgrades(self) -> None: ...

    # --- Admin System Tools ----------------------------------------------
    @abstractmethod
    def system_info(self) -> dict: ...

    @abstractmethod
    def list_processes(self) -> list[dict]: ...

    @abstractmethod
    def kill_process(self, pid: int) -> None: ...

    @abstractmethod
    def service_action(self, name: str, action: str) -> None: ...

    @abstractmethod
    def read_config_file(self, key: str) -> str: ...

    @abstractmethod
    def write_config_file(self, key: str, content: str) -> None: ...

    # --- Mail Queue & Backup Restore -------------------------------------
    @abstractmethod
    def mail_queue(self) -> list[dict]: ...

    @abstractmethod
    def flush_mail_queue(self) -> None: ...

    @abstractmethod
    def restore_backup(self, kind: str, target: str, path: str) -> None: ...

    # --- Live Logs -------------------------------------------------------
    @abstractmethod
    def tail_log(self, log_key: str, lines: int = 80) -> str: ...

    # --- System Backup & Admin Console -----------------------------------
    @abstractmethod
    def run_system_backup(self) -> dict: ...

    @abstractmethod
    def run_admin_console(self, command: str) -> str: ...
