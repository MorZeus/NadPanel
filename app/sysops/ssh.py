"""SSH-backed sysops driver for real Linux hosts (test VM / production).

Implements SysOps over paramiko. Security rules enforced here:

  * Every identifier interpolated into a command (username, domain, dbname,
    service name, email local part) is validated against a strict allow-list
    regex BEFORE it touches the shell. Anything else raises ValidationError.
  * Passwords/secrets are NEVER placed in argv (visible via ``ps``). They are
    streamed through the encrypted SSH stdin channel instead
    (``chpasswd``, ``mysql``, ``mkpasswd``).
  * ``sudo -n`` is used so a sudo prompt can never hang the panel.
  * Virtual-host installation is atomic: the config is written to
    sites-available, validated with ``nginx -t``, and only then enabled and
    reloaded. On failure the file is removed and the exception propagates so
    the service layer rolls back its DB row.
"""
from __future__ import annotations

import re
import time
from typing import Optional

import paramiko

from .. import security
from .base import SysOps, ServiceStatus, BackupInfo

# --- Strict identifier allow-lists (defence in depth; services validate too) --
_SVC_RE = re.compile(r"^[A-Za-z0-9@._-]{1,64}$")
_LOCALPART_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# Canonical on-host layout (installed by tools/vm_setup.sh):
WEBROOT_BASE = "/var/www"            # /var/www/<domain>/public_html
VHOST_AVAIL = "/etc/nginx/sites-available"
VHOST_ENABLED = "/etc/nginx/sites-enabled"
DOVECOT_USERS = "/etc/dovecot/users"
MAIL_BASE = "/var/mail"             # /var/mail/<domain>/<localpart>
BACKUP_DIR = "/var/backups/hostpanel"
SSL_BASE = "/etc/nginx/ssl"         # /etc/nginx/ssl/<domain>/{fullchain,privkey}.pem


class SshError(RuntimeError):
    """Raised when a remote command fails."""


class SshSysOps(SysOps):
    """Real-host driver using paramiko with NOPASSWD sudo."""

    def __init__(self, host: str, user: str, password: Optional[str] = None,
                 key_filename: Optional[str] = None, port: int = 22,
                 timeout: float = 15.0) -> None:
        self.host = host
        self.user = user
        self._password = password
        self._key_filename = key_filename
        self._port = port
        self._timeout = timeout
        self._client: Optional[paramiko.SSHClient] = None
        self._vmail_uid: Optional[str] = None
        self._vmail_gid: Optional[str] = None

    # --- connection management ------------------------------------------
    def _connect(self) -> paramiko.SSHClient:
        if self._client is not None:
            transport = self._client.get_transport()
            if transport is not None and transport.is_active():
                return self._client
        client = paramiko.SSHClient()
        client.load_system_host_keys()
        # First connection to a new host: accept and remember its key.
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        kwargs = dict(
            hostname=self.host,
            port=self._port,
            username=self.user,
            timeout=self._timeout,
            banner_timeout=self._timeout,
            auth_timeout=self._timeout,
            allow_agent=False,
            look_for_keys=True,
        )
        if self._password:
            kwargs["password"] = self._password
        client.connect(**kwargs)
        transport = client.get_transport()
        if transport is not None:
            transport.set_keepalive(30)
        self._client = client
        return client

    def close(self) -> None:
        if self._client is not None:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

    def _exec(self, command: str, stdin_data: Optional[str] = "",
               sudo: bool = False, check: bool = True) -> tuple[int, str, str]:
        """Run a command over SSH. Returns (exit_status, stdout, stderr).

        ``stdin_data`` is streamed through the encrypted channel — use it for
        all secrets so they never appear in argv.
        """
        client = self._connect()
        transport = client.get_transport()
        if transport is None or not transport.is_active():
            self.close()
            client = self._connect()
        # Wrap the WHOLE command in `sudo -n sh -c '...'` so sudo applies to
        # every part of a compound command (`a && b`), not just the first.
        full = f"sudo -n sh -c {self._sh_quote(command)}" if sudo else command
        chan = client.get_transport().open_session(timeout=self._timeout)
        chan.exec_command(full)
        if stdin_data:
            chan.sendall(stdin_data.encode("utf-8"))
        chan.shutdown_write()
        out = chan.makefile("rb").read()
        err = chan.makefile_stderr("rb").read()
        status = chan.recv_exit_status()
        chan.close()
        stdout_s = out.decode("utf-8", errors="replace")
        stderr_s = err.decode("utf-8", errors="replace")
        if check and status != 0:
            raise SshError(f"command failed ({status}): {stderr_s.strip() or stdout_s.strip()}")
        return status, stdout_s, stderr_s

    def _run(self, command: str, sudo: bool = False) -> str:
        _, out, _ = self._exec(command, sudo=sudo)
        return out

    # --- validation helpers ------------------------------------------------
    @staticmethod
    def _check_username(username: str) -> str:
        username = (username or "").strip().lower()
        if not security.is_valid_username(username):
            raise security.ValidationError("نام کاربری نامعتبر است.")
        return username

    @staticmethod
    def _check_domain(domain: str) -> str:
        domain = (domain or "").strip().lower().strip(".")
        if not security.is_valid_domain(domain):
            raise security.ValidationError("نام دامنه نامعتبر است.")
        return domain

    @staticmethod
    def _check_dbname(name: str) -> str:
        name = (name or "").strip().lower()
        if not security.is_valid_dbname(name):
            raise security.ValidationError("نام دیتابیس نامعتبر است.")
        return name

    @staticmethod
    def _check_service(name: str) -> str:
        name = (name or "").strip()
        if not _SVC_RE.match(name):
            raise security.ValidationError("نام سرویس نامعتبر است.")
        return name

    @staticmethod
    def _check_address(address: str) -> tuple[str, str]:
        """Validate an email address; return (localpart, domain)."""
        address = (address or "").strip().lower()
        if not security.is_valid_email(address) or "@" not in address:
            raise security.ValidationError("آدرس ایمیل نامعتبر است.")
        local, domain = address.split("@", 1)
        if not _LOCALPART_RE.match(local):
            raise security.ValidationError("بخش محلی ایمیل نامعتبر است.")
        return local, SshSysOps._check_domain(domain)

    @staticmethod
    def _sh_quote(value: str) -> str:
        """POSIX single-quote escaping for values that must reach a shell."""
        return "'" + value.replace("'", "'\\''") + "'"

    @staticmethod
    def _grep_escape(value: str) -> str:
        """Escape BRE metacharacters ('.' especially) for a grep pattern.

        Validated local parts/domains can only contain [A-Za-z0-9._-]; only
        '.' is a regex metacharacter here, so escaping it is sufficient.
        """
        return value.replace(".", r"\.")

    # --- Linux account management ------------------------------------
    def user_exists(self, username: str) -> bool:
        username = self._check_username(username)
        status, _, _ = self._exec(f"id -u {username}", check=False)
        return status == 0

    def create_user(self, username: str, password: str, shell: str = "/bin/false") -> None:
        username = self._check_username(username)
        if not re.match(r"^/[A-Za-z0-9/._-]{1,64}$", shell or ""):
            raise security.ValidationError("مسیر shell نامعتبر است.")
        if self.user_exists(username):
            raise SshError(f"کاربر {username} از قبل وجود دارد.")
        self._exec(f"useradd -m -d /home/{username} -s {shell} {username}", sudo=True)
        # Password via stdin -> never in argv.
        self._exec("chpasswd", stdin_data=f"{username}:{password}\n", sudo=True)

    def delete_user(self, username: str) -> None:
        username = self._check_username(username)
        self._exec(f"userdel -r {username}", sudo=True)

    def set_user_password(self, username: str, password: str) -> None:
        username = self._check_username(username)
        self._exec("chpasswd", stdin_data=f"{username}:{password}\n", sudo=True)

    # --- Web roots / virtual hosts -----------------------------------
    def ensure_webroot(self, domain: str) -> str:
        from .nginx_conf import render_default_index
        domain = self._check_domain(domain)
        root = f"{WEBROOT_BASE}/{domain}/public_html"
        self._exec(f"mkdir -p {root}", sudo=True)
        _, exists, _ = self._exec(f"test -f {root}/index.html && echo YES || echo NO", sudo=True, check=False)
        if exists.strip() != "YES":
            self._exec(f"tee {root}/index.html >/dev/null", sudo=True, stdin_data=render_default_index(domain))
        return root

    def remove_webroot(self, domain: str) -> None:
        domain = self._check_domain(domain)
        self._exec(f"rm -rf {WEBROOT_BASE}/{domain}", sudo=True)

    def write_vhost(self, domain: str, config_text: str) -> None:
        """Atomically install a vhost: write -> nginx -t -> enable -> reload.

        On any failure the installed file is removed so the host stays clean.
        """
        domain = self._check_domain(domain)
        avail = f"{VHOST_AVAIL}/{domain}"
        enabled = f"{VHOST_ENABLED}/{domain}"
        try:
            # Stream the (trusted, renderer-generated) config via stdin.
            self._exec(f"tee {avail} >/dev/null", stdin_data=config_text, sudo=True)
            self._exec("nginx -t", sudo=True)
            self._exec(f"ln -sfn {avail} {enabled}", sudo=True)
            self._exec("systemctl reload nginx", sudo=True)
        except Exception:
            # Roll back: remove whatever we installed.
            try:
                self._exec(f"rm -f {enabled} {avail}", sudo=True, check=False)
            except Exception:
                pass
            raise

    def remove_vhost(self, domain: str) -> None:
        domain = self._check_domain(domain)
        self._exec(f"rm -f {VHOST_ENABLED}/{domain} {VHOST_AVAIL}/{domain}", sudo=True)
        self._exec("systemctl reload nginx", sudo=True, check=False)

    def reload_webserver(self) -> None:
        self._exec("nginx -t && systemctl reload nginx", sudo=True)

    # --- Databases -----------------------------------------------------
    def create_database(self, name: str, db_user: str, db_password: str) -> None:
        name = self._check_dbname(name)
        db_user = self._check_username(db_user)
        # SQL is streamed via stdin (secrets never hit argv). Identifiers are
        # validated above; the password is escaped for SQL string literals.
        pw = db_password.replace("\\", "\\\\").replace("'", "''")
        sql = (
            f"CREATE DATABASE IF NOT EXISTS `{name}`;"
            f"CREATE USER IF NOT EXISTS '{db_user}'@'localhost' IDENTIFIED BY '{pw}';"
            f"GRANT ALL PRIVILEGES ON `{name}`.* TO '{db_user}'@'localhost';"
            f"FLUSH PRIVILEGES;"
        )
        self._exec("mysql", stdin_data=sql, sudo=True)

    def drop_database(self, name: str) -> None:
        name = self._check_dbname(name)
        db_user = f"{name[:16]}_u"
        sql = (
            f"DROP DATABASE IF EXISTS `{name}`;"
            f"DROP USER IF EXISTS '{db_user}'@'localhost';"
            f"FLUSH PRIVILEGES;"
        )
        self._exec("mysql", stdin_data=sql, sudo=True)

    # --- Mail ----------------------------------------------------------
    def _filter_passwd_file(self, address: str, append_line: str = "") -> None:
        """Rewrite /etc/dovecot/users atomically: drop any line for
        ``address`` then optionally append ``append_line``.

        The address is escaped for grep (only '.' can be a metacharacter in a
        validated local-part/domain). Uses a temp file + mv for atomicity.
        """
        local, domain = self._check_address(address)
        pattern = self._grep_escape(f"{local}@{domain}")
        tmp = "/tmp/hp_dovecot_users.$$"
        # grep -v keeps everything except the matching line; the file may not
        # exist yet, so tolerate a missing source.
        grep_cmd = f"grep -v '^{pattern}:' {self._sh_quote(DOVECOT_USERS)} 2>/dev/null || true"
        if append_line:
            quoted = self._sh_quote(append_line)
            cmd = f"{{ {grep_cmd}; echo {quoted}; }} > {tmp} && mv {tmp} {self._sh_quote(DOVECOT_USERS)}"
        else:
            cmd = f"{grep_cmd} > {tmp} && mv {tmp} {self._sh_quote(DOVECOT_USERS)}"
        self._exec(cmd, sudo=True)

    def create_mailbox(self, address: str, password: str, quota_mb: int = 0) -> None:
        local, domain = self._check_address(address)
        # 1) Maildir storage.
        maildir = f"{MAIL_BASE}/{domain}/{local}"
        self._exec(f"mkdir -p {maildir}", sudo=True)
        self._exec(f"chown -R vmail:vmail {self._sh_quote(MAIL_BASE)} 2>/dev/null || true",
                   sudo=True, check=False)
        # 2) Credential hash: mkpasswd reads the password from stdin (argv-safe).
        _, hashed, err = self._exec("mkpasswd -m sha-512", stdin_data=password + "\n",
                                     sudo=True, check=False)
        hashed = hashed.strip()
        if not hashed.startswith("$6$"):
            raise SshError(f"unable to hash mailbox password: {err.strip()}")
        # 3) Upsert into dovecot passwd-file (idempotent). The entry must
        # carry userdb fields (uid:gid) or dovecot rejects login with
        # "missing userdb info". Maildirs are owned by vmail (uid/gid 997/998
        # on Ubuntu 22.04), resolved once and cached.
        if self._vmail_uid is None:
            _, out, _ = self._exec("id -u vmail", sudo=True, check=False)
            self._vmail_uid = out.strip() or "997"
            _, out, _ = self._exec("id -g vmail", sudo=True, check=False)
            self._vmail_gid = out.strip() or "998"
        line = (f"{local}@{domain}:{{SHA512-CRYPT}}{hashed}"
                f":{self._vmail_uid}:{self._vmail_gid}::::")
        self._filter_passwd_file(address, append_line=line)

    def remove_mailbox(self, address: str) -> None:
        local, domain = self._check_address(address)
        self._filter_passwd_file(address)
        self._exec(f"rm -rf {self._sh_quote(MAIL_BASE)}/{domain}/{local}", sudo=True, check=False)

    # --- SSL certificates ------------------------------------------------------
    def issue_selfsigned_cert(self, domain: str) -> tuple[str, str]:
        domain = self._check_domain(domain)
        d = f"{SSL_BASE}/{domain}"
        self._exec(f"install -d -m 700 {self._sh_quote(d)}", sudo=True)
        cert = f"{d}/fullchain.pem"
        key = f"{d}/privkey.pem"
        # openssl reads no secrets from argv; -nodes keeps the key unencrypted
        # (nginx needs it unattended). 10 years validity, RSA 2048.
        self._exec(
            f"openssl req -x509 -newkey rsa:2048 -nodes "
            f"-keyout {self._sh_quote(key)} -out {self._sh_quote(cert)} "
            f"-days 3650 -subj {self._sh_quote('/CN=' + domain)} "
            f"-addext 'subjectAltName=DNS:{domain},DNS:www.{domain}'",
            sudo=True,
        )
        self._exec(f"chmod 600 {self._sh_quote(key)}", sudo=True)
        return cert, key

    def issue_letsencrypt_cert(self, domain: str, email: str) -> tuple[str, str]:
        domain = self._check_domain(domain)
        email = (email or "").strip()
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
            raise security.ValidationError("ایمیل نامعتبر برای Let's Encrypt.")
        webroot = self.ensure_webroot(domain)
        domains_flags = f"-d {self._sh_quote(domain)}"
        if domain.count(".") == 1:
            domains_flags += f" -d {self._sh_quote('www.' + domain)}"
        self._exec(
            f"certbot certonly --webroot -w {self._sh_quote(webroot)} --non-interactive --agree-tos "
            f"-m {self._sh_quote(email)} {domains_flags}",
            sudo=True,
        )
        cert = f"/etc/letsencrypt/live/{domain}/fullchain.pem"
        key = f"/etc/letsencrypt/live/{domain}/privkey.pem"
        _, out, _ = self._exec(f"test -r {self._sh_quote(cert)} && echo YES || echo NO",
                               sudo=True, check=False)
        if out.strip() != "YES":
            raise SshError(f"Let's Encrypt cert not found for {domain}.")
        return cert, key

    def remove_certs(self, domain: str) -> None:
        domain = self._check_domain(domain)
        self._exec(f"rm -rf {self._sh_quote(SSL_BASE + '/' + domain)}", sudo=True, check=False)
        self._exec(f"rm -rf {self._sh_quote('/etc/letsencrypt/live/' + domain)}", sudo=True, check=False)

    def sync_ssh_user(self, username: str, enabled: bool, password: str = "") -> None:
        """Ensure Linux system user exists and is jailed to /home/<user> for SFTP/SSH."""
        uname = (username or "").strip().lower()
        if not re.match(r"^[a-z_][a-z0-9_-]{0,31}$", uname) or uname in ("root", "netadmin", "www-data"):
            return
        shell = "/bin/bash" if enabled else "/usr/sbin/nologin"
        self._exec("groupadd -f sftpusers", sudo=True, check=False)
        _, exists, _ = self._exec(f"id -u {self._sh_quote(uname)} >/dev/null 2>&1 && echo YES || echo NO", check=False)
        if exists.strip() != "YES":
            if not enabled:
                return
            self._exec(f"useradd -m -s {shell} -G sftpusers {self._sh_quote(uname)}", sudo=True)
        else:
            self._exec(f"usermod -s {shell} -aG sftpusers {self._sh_quote(uname)}", sudo=True)
        # OpenSSH ChrootDirectory requires /home/<user> owned by root:root (0755)
        home_dir = f"/home/{uname}"
        self._exec(
            f"mkdir -p {self._sh_quote(home_dir + '/domains')} && "
            f"chown root:root {self._sh_quote(home_dir)} && chmod 0755 {self._sh_quote(home_dir)} && "
            f"chown -R {self._sh_quote(uname + ':' + uname)} {self._sh_quote(home_dir + '/domains')}",
            sudo=True,
        )
        if password:
            self._exec("chpasswd", sudo=True, stdin_data=f"{uname}:{password}\n")

    def sync_bind_zone(self, domain: str, zone_text: str) -> str:
        """Install & validate a BIND9 zone file with named-checkzone and reload."""
        domain = self._check_domain(domain)
        zone_file = f"/etc/bind/zones/db.{domain}"
        tmp_file = f"/tmp/db.{domain}.new"
        self._exec(f"mkdir -p /etc/bind/zones && tee {self._sh_quote(tmp_file)} >/dev/null", sudo=True, stdin_data=zone_text)
        _, check_out, _ = self._exec(
            f"named-checkzone {self._sh_quote(domain)} {self._sh_quote(tmp_file)}",
            sudo=True,
        )
        self._exec(f"mv {self._sh_quote(tmp_file)} {self._sh_quote(zone_file)}", sudo=True)
        conf_line = f'zone "{domain}" {{ type master; file "{zone_file}"; }};'
        self._exec(
            f"touch /etc/bind/named.conf.nadpanel && "
            f"grep -qF {self._sh_quote(zone_file)} /etc/bind/named.conf.nadpanel || "
            f"echo {self._sh_quote(conf_line)} | sudo -n tee -a /etc/bind/named.conf.nadpanel >/dev/null",
            sudo=True,
        )
        self._exec("named-checkconf && (rndc reload || systemctl reload named || systemctl reload bind9)", sudo=True)
        return check_out.strip()

    # --- Backups -----------------------------------------------------------
    # Backups live on the host under BACKUP_DIR. Filenames are generated by
    # the driver from validated identifiers + timestamp, never from raw user
    # input, and read/remove paths are re-validated against that pattern.
    _BACKUP_NAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{1,120}$")

    def _check_backup_path(self, path: str) -> str:
        path = (path or "").strip()
        prefix = BACKUP_DIR + "/"
        if not path.startswith(prefix):
            raise security.ValidationError("مسیر backup نامعتبر است.")
        name = path[len(prefix):]
        if "/" in name or not self._BACKUP_NAME_RE.match(name):
            raise security.ValidationError("نام فایل backup نامعتبر است.")
        return path

    def _backup_file_info(self, path: str) -> int:
        _, out, _ = self._exec(f"stat -c %s {self._sh_quote(path)}", sudo=True, check=False)
        try:
            return int(out.strip())
        except ValueError:
            return 0

    def backup_database(self, name: str) -> BackupInfo:
        import time as _t
        name = self._check_dbname(name)
        ts = int(_t.time())
        dest = f"{BACKUP_DIR}/{name}_{ts}.sql.gz"
        self._exec(f"install -d -m 750 {BACKUP_DIR}", sudo=True)
        # mariadb-dump authenticates as root via unix_socket (sudo); no
        # password touches argv. Output is gzipped on the host.
        self._exec(
            f"mariadb-dump --single-transaction --skip-lock-tables {name} | gzip > {self._sh_quote(dest)}",
            sudo=True,
        )
        size = self._backup_file_info(dest)
        if size <= 0:
            raise SshError(f"backup of database {name} produced an empty file.")
        return BackupInfo(kind="database", target=name, path=dest,
                          size=size, created_at=float(ts))

    def backup_webroot(self, domain: str) -> BackupInfo:
        import time as _t
        domain = self._check_domain(domain)
        ts = int(_t.time())
        dest = f"{BACKUP_DIR}/{domain}_{ts}.webroot.tar.gz"
        self._exec(f"install -d -m 750 {BACKUP_DIR}", sudo=True)
        self._exec(
            f"tar -czf {self._sh_quote(dest)} -C {WEBROOT_BASE} {domain}",
            sudo=True,
        )
        size = self._backup_file_info(dest)
        if size <= 0:
            raise SshError(f"backup of webroot {domain} produced an empty file.")
        return BackupInfo(kind="webroot", target=domain, path=dest,
                          size=size, created_at=float(ts))

    def read_backup(self, path: str) -> bytes:
        path = self._check_backup_path(path)
        # base64 keeps the payload binary-safe over the text channel.
        _, out, err = self._exec(f"base64 {self._sh_quote(path)}", sudo=True, check=False)
        if not out.strip():
            raise SshError(f"backup file unreadable: {err.strip()}")
        import base64 as _b64
        return _b64.b64decode(out)

    def remove_backup(self, path: str) -> None:
        path = self._check_backup_path(path)
        self._exec(f"rm -f {self._sh_quote(path)}", sudo=True)

    # --- Services --------------------------------------------------------
    def service_status(self, name: str) -> ServiceStatus:
        name = self._check_service(name)
        status, out, _ = self._exec(f"systemctl is-active {name}", check=False)
        running = status == 0 and out.strip() == "active"
        detail = out.strip() if out.strip() else ("active" if running else "inactive")
        return ServiceStatus(name=name, running=running, detail=detail)

    def restart_service(self, name: str) -> None:
        name = self._check_service(name)
        self._exec(f"systemctl restart {name}", sudo=True)

    # --- Security & Server Hardening -------------------------------------
    def security_overview(self) -> dict:
        _, ufw_out, _ = self._exec("ufw status numbered", sudo=True, check=False)
        ufw_active = "Status: active" in ufw_out
        ufw_rules = []
        for line in ufw_out.splitlines():
            m = re.match(r"^\[\s*(\d+)\]\s+(.+)$", line.strip())
            if m:
                ufw_rules.append({"num": int(m.group(1)), "rule": m.group(2).strip()})

        _, f2b_out, _ = self._exec("fail2ban-client status", sudo=True, check=False)
        jails = []
        for line in f2b_out.splitlines():
            if "Jail list:" in line:
                raw_jails = line.split(":", 1)[1].strip()
                for jname in [j.strip() for j in raw_jails.split(",") if j.strip()]:
                    if not re.match(r"^[a-zA-Z0-9_-]+$", jname):
                        continue
                    _, j_out, _ = self._exec(f"fail2ban-client status {jname}", sudo=True, check=False)
                    banned = []
                    for jl in j_out.splitlines():
                        if "Banned IP list:" in jl:
                            banned = [ip.strip() for ip in jl.split(":", 1)[1].split() if ip.strip()]
                    jails.append({"jail": jname, "banned": banned})

        _, syncookies, _ = self._exec("sysctl -n net.ipv4.tcp_syncookies", check=False)
        _, rp_filter, _ = self._exec("sysctl -n net.ipv4.conf.all.rp_filter", check=False)
        _, apparmor, _ = self._exec("systemctl is-active apparmor", check=False)
        _, ssh_test, _ = self._exec("sshd -T 2>/dev/null | grep -E '^(permitrootlogin|maxauthtries) '", sudo=True, check=False)
        ssh_info = {}
        for sline in ssh_test.splitlines():
            parts = sline.strip().split(None, 1)
            if len(parts) == 2:
                ssh_info[parts[0]] = parts[1]

        return {
            "ufw_active": ufw_active,
            "ufw_rules": ufw_rules,
            "fail2ban_jails": jails,
            "ssh": {
                "permit_root": ssh_info.get("permitrootlogin", "unknown"),
                "max_auth_tries": ssh_info.get("maxauthtries", "unknown"),
            },
            "sysctl": {
                "tcp_syncookies": syncookies.strip() or "0",
                "rp_filter": rp_filter.strip() or "0",
            },
            "apparmor": apparmor.strip() or "unknown",
        }

    def firewall_allow(self, port: int, proto: str = "tcp", source_ip: str = "") -> None:
        port_i = int(port)
        if not (1 <= port_i <= 65535) or proto not in ("tcp", "udp"):
            raise SshError("invalid port or protocol")
        if source_ip.strip():
            import ipaddress
            ipaddress.ip_network(source_ip.strip(), strict=False)
            self._exec(
                f"ufw allow from {self._sh_quote(source_ip.strip())} to any port {port_i} proto {proto}",
                sudo=True,
            )
        else:
            self._exec(f"ufw allow {port_i}/{proto}", sudo=True)

    def firewall_deny_ip(self, ip: str) -> None:
        import ipaddress
        ipaddress.ip_network(ip.strip(), strict=False)
        self._exec(f"ufw insert 1 deny from {self._sh_quote(ip.strip())} to any", sudo=True)

    def firewall_delete_rule(self, rule_num: int) -> None:
        num = int(rule_num)
        if num < 1:
            raise SshError("invalid rule number")
        self._exec(f"ufw --force delete {num}", sudo=True)

    def fail2ban_unban(self, jail: str, ip: str) -> None:
        import ipaddress
        if not re.match(r"^[a-zA-Z0-9_-]+$", jail):
            raise SshError("invalid jail name")
        ipaddress.ip_address(ip.strip())
        self._exec(f"fail2ban-client set {jail} unbanip {self._sh_quote(ip.strip())}", sudo=True)

    def apply_server_hardening(self) -> list[str]:
        results = []
        # 1. Kernel / Network sysctl hardening
        sysctl_conf = (
            "net.ipv4.tcp_syncookies = 1\n"
            "net.ipv4.conf.all.rp_filter = 1\n"
            "net.ipv4.conf.default.rp_filter = 1\n"
            "net.ipv4.conf.all.accept_redirects = 0\n"
            "net.ipv4.conf.all.send_redirects = 0\n"
            "net.ipv4.conf.all.log_martians = 1\n"
        )
        self._write_root_file("/etc/sysctl.d/99-hostpanel-hardening.conf", sysctl_conf)
        self._exec("sysctl --system", sudo=True, check=False)
        results.append("sysctl: hardened")

        # 2. SSH baseline hardening (keep key auth, restrict root password & auth tries)
        ssh_conf = (
            "PermitRootLogin prohibit-password\n"
            "MaxAuthTries 4\n"
            "X11Forwarding no\n"
        )
        self._write_root_file("/etc/ssh/sshd_config.d/99-hostpanel.conf", ssh_conf)
        st, _, _ = self._exec("sshd -t", sudo=True, check=False)
        if st == 0:
            self._exec("systemctl reload ssh || systemctl reload sshd", sudo=True, check=False)
            results.append("sshd: hardened")

        # 3. UFW safe baseline (never lock out SSH port 22)
        self._exec("ufw allow 22/tcp", sudo=True, check=False)
        self._exec("ufw allow 80/tcp", sudo=True, check=False)
        self._exec("ufw allow 443/tcp", sudo=True, check=False)
        self._exec("ufw --force enable", sudo=True, check=False)
        results.append("ufw: enabled with 22,80,443")
        return results

    # --- OS Patch & Update Management ------------------------------------
    def system_updates_status(self) -> dict:
        self._exec("apt-get update -qq", sudo=True, check=False)
        _, out, _ = self._exec("apt list --upgradable 2>/dev/null", check=False)
        upgradable = []
        for line in out.splitlines():
            if "/" not in line or line.startswith("Listing"):
                continue
            # Example: openssl/jammy-security 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.14]
            parts = line.split()
            pkg_repo = parts[0]
            pkg = pkg_repo.split("/", 1)[0]
            repo = pkg_repo.split("/", 1)[1] if "/" in pkg_repo else ""
            new_ver = parts[1] if len(parts) > 1 else ""
            cur_ver = ""
            if "upgradable from:" in line:
                cur_ver = line.split("upgradable from:", 1)[1].rstrip("]").strip()
            is_sec = "security" in repo.lower()
            upgradable.append({
                "package": pkg,
                "current_version": cur_ver,
                "new_version": new_ver,
                "is_security": is_sec,
            })
        _, unatt, _ = self._exec("systemctl is-active unattended-upgrades", check=False)
        _, reb, _ = self._exec("test -f /var/run/reboot-required && echo yes || echo no", check=False)
        return {
            "unattended_enabled": unatt.strip() == "active",
            "reboot_required": reb.strip() == "yes",
            "upgradable": upgradable,
            "security_count": sum(1 for u in upgradable if u["is_security"]),
            "total_count": len(upgradable),
        }

    def apply_system_updates(self, security_only: bool = True) -> dict:
        before = self.system_updates_status()
        if security_only:
            self._exec(
                "DEBIAN_FRONTEND=noninteractive unattended-upgrade -v",
                sudo=True,
                check=False,
            )
        else:
            self._exec(
                'DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" upgrade',
                sudo=True,
            )
        after = self.system_updates_status()
        before_pkgs = {u["package"] for u in before["upgradable"]}
        after_pkgs = {u["package"] for u in after["upgradable"]}
        applied = sorted(before_pkgs - after_pkgs)
        return {"applied": applied, "count": len(applied), "security_only": security_only}

    def enable_unattended_upgrades(self) -> None:
        self._exec("DEBIAN_FRONTEND=noninteractive apt-get install -y unattended-upgrades", sudo=True)
        self._exec("systemctl enable --now unattended-upgrades", sudo=True)

    # --- Admin System Tools ----------------------------------------------
    _ALLOWED_CONFIG_FILES = {
        "nginx.conf": "/etc/nginx/nginx.conf",
        "php.ini": "/etc/php/8.1/fpm/php.ini",
        "exim4.conf": "/etc/exim4/exim4.conf.template",
    }

    def system_info(self) -> dict:
        _, host, _ = self._exec("hostname", check=False)
        _, os_rel, _ = self._exec(". /etc/os-release && echo \"$PRETTY_NAME\"", check=False)
        _, kern, _ = self._exec("uname -r", check=False)
        _, up, _ = self._exec("uptime -p", check=False)
        _, cpus, _ = self._exec("nproc", check=False)
        _, load, _ = self._exec("cat /proc/loadavg | awk '{print $1, $2, $3}'", check=False)
        _, mem, _ = self._exec("free -m | awk '/Mem:/ {print $2, $3}'", check=False)
        _, disk, _ = self._exec("df -BG / | awk 'NR==2 {gsub(\"G\",\"\",$2); gsub(\"G\",\"\",$3); print $2, $3}'", check=False)
        m_parts = mem.strip().split()
        d_parts = disk.strip().split()
        return {
            "hostname": host.strip(),
            "os": os_rel.strip() or "Ubuntu",
            "kernel": kern.strip(),
            "uptime": up.strip(),
            "cpu_cores": int(cpus.strip()) if cpus.strip().isdigit() else 1,
            "load_avg": load.strip(),
            "ram_total_mb": int(m_parts[0]) if len(m_parts) >= 2 and m_parts[0].isdigit() else 0,
            "ram_used_mb": int(m_parts[1]) if len(m_parts) >= 2 and m_parts[1].isdigit() else 0,
            "disk_total_gb": int(d_parts[0]) if len(d_parts) >= 2 and d_parts[0].isdigit() else 0,
            "disk_used_gb": int(d_parts[1]) if len(d_parts) >= 2 and d_parts[1].isdigit() else 0,
        }

    def list_processes(self) -> list[dict]:
        _, out, _ = self._exec("ps -eo pid,user,pcpu,pmem,comm --sort=-pcpu | head -n 35", check=False)
        procs = []
        for line in out.splitlines()[1:]:
            parts = line.split(None, 4)
            if len(parts) == 5 and parts[0].isdigit():
                procs.append({
                    "pid": int(parts[0]),
                    "user": parts[1],
                    "cpu": parts[2],
                    "mem": parts[3],
                    "command": parts[4],
                })
        return procs

    def kill_process(self, pid: int) -> None:
        pid_i = int(pid)
        if pid_i <= 1:
            raise SshError("refusing to kill PID <= 1")
        self._exec(f"kill -15 {pid_i}", sudo=True)

    def service_action(self, name: str, action: str) -> None:
        name = self._check_service(name)
        if action not in ("start", "stop", "restart", "reload"):
            raise SshError(f"invalid service action: {action}")
        self._exec(f"systemctl {action} {name}", sudo=True)

    def read_config_file(self, key: str) -> str:
        path = self._ALLOWED_CONFIG_FILES.get(key)
        if not path:
            raise SshError(f"disallowed config key: {key}")
        _, out, _ = self._exec(f"cat {self._sh_quote(path)}", sudo=True)
        return out

    def write_config_file(self, key: str, content: str) -> None:
        path = self._ALLOWED_CONFIG_FILES.get(key)
        if not path:
            raise SshError(f"disallowed config key: {key}")
        bak = f"{path}.hp_bak"
        self._exec(f"cp -f {self._sh_quote(path)} {self._sh_quote(bak)}", sudo=True)
        self._write_root_file(path, content)
        if key == "nginx.conf":
            st, _, err = self._exec("nginx -t", sudo=True, check=False)
            if st != 0:
                self._exec(f"mv -f {self._sh_quote(bak)} {self._sh_quote(path)}", sudo=True, check=False)
                raise SshError(f"nginx -t failed (rolled back): {err.strip()}")
            self._exec("systemctl reload nginx", sudo=True)

    # --- Mail Queue & Backup Restore -------------------------------------
    def mail_queue(self) -> list[dict]:
        _, out, _ = self._exec("exim -bp 2>/dev/null || mailq 2>/dev/null", sudo=True, check=False)
        items = []
        for line in out.splitlines():
            # Typical exim -bp line: " 2m  4.2K 1qAbCd-000123-45 <sender@domain>"
            parts = line.strip().split()
            if len(parts) >= 4 and "-" in parts[2]:
                items.append({
                    "age": parts[0],
                    "size": parts[1],
                    "id": parts[2],
                    "sender": parts[3].strip("<>"),
                    "recipient": "",
                })
        return items

    def flush_mail_queue(self) -> None:
        self._exec("exim -qf 2>/dev/null || postqueue -f 2>/dev/null || true", sudo=True, check=False)

    def restore_backup(self, kind: str, target: str, path: str) -> None:
        path = self._check_backup_path(path)
        if kind == "database":
            target = self._check_dbname(target)
            self._exec(f"mariadb {self._sh_quote(target)} < {self._sh_quote(path)}", sudo=True)
        elif kind == "webroot":
            target = self._check_domain(target)
            self._exec(f"install -d -m 755 {WEBROOT_BASE}/{target}", sudo=True)
            self._exec(f"tar -xzf {self._sh_quote(path)} -C {WEBROOT_BASE}", sudo=True)
        else:
            raise SshError(f"unsupported backup kind: {kind}")

    # --- Live Logs -------------------------------------------------------
    _ALLOWED_LOGS = {
        "nginx_access": "/var/log/nginx/access.log",
        "nginx_error": "/var/log/nginx/error.log",
        "php_fpm": "/var/log/php8.1-fpm.log",
        "exim": "/var/log/exim4/mainlog",
        "auth": "/var/log/auth.log",
    }

    def tail_log(self, log_key: str, lines: int = 80) -> str:
        path = self._ALLOWED_LOGS.get(log_key)
        if not path:
            raise SshError(f"disallowed log key: {log_key}")
        n = max(10, min(int(lines or 80), 500))
        _, out, _ = self._exec(f"tail -n {n} {self._sh_quote(path)} 2>/dev/null || echo '(empty)'", sudo=True, check=False)
        return out

    # --- System Backup & Admin Console -----------------------------------
    def run_system_backup(self) -> dict:
        import time as _t
        ts = int(_t.time())
        dest = f"{BACKUP_DIR}/system_{ts}.tar.gz"
        self._exec(f"install -d -m 750 {BACKUP_DIR}", sudo=True)
        self._exec(f"tar -czf {self._sh_quote(dest)} /etc/nginx /etc/php /etc/exim4 /etc/dovecot 2>/dev/null || true", sudo=True)
        size = self._backup_file_info(dest)
        return {"path": dest, "size": size}

    def run_admin_console(self, command: str) -> str:
        cmd = (command or "").strip()
        if not cmd or len(cmd) > 500:
            raise SshError("invalid command length")
        _, out, err = self._exec(cmd, sudo=False, check=False)
        return (out + ("\n" + err if err else "")).strip()