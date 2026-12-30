#!/usr/bin/env bash
# NadPanel — Free & Open-Source One-Line Installer (Ubuntu 22.04+ / Debian 12+)
# Usage: curl -fsSL https://raw.githubusercontent.com/MorZeus/NadPanel/main/install.sh | sudo bash
set -euo pipefail

APP_DIR="/opt/nadpanel"
REPO_URL="${NADPANEL_REPO:-https://github.com/MorZeus/NadPanel.git}"
PANEL_PORT="${NADPANEL_PORT:-2222}"
SERVICE_USER="nadpanel"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Please run as root (e.g. curl -fsSL ... | sudo bash)"
  exit 1
fi

echo "=========================================="
echo "   NadPanel Installer (Ubuntu / Debian)   "
echo "=========================================="

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
  git curl sudo python3 python3-venv python3-pip \
  nginx mariadb-server php-fpm php-mysql php-curl php-gd php-mbstring php-xml php-zip \
  bind9 bind9utils redis-server \
  exim4 dovecot-core dovecot-imapd dovecot-pop3d \
  opendkim opendkim-tools spamassassin spamc \
  pure-ftpd certbot python3-certbot-nginx ufw fail2ban

if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
  useradd -r -m -s /bin/bash "$SERVICE_USER"
fi

echo "${SERVICE_USER} ALL=(ALL) NOPASSWD:ALL" > "/etc/sudoers.d/${SERVICE_USER}"
chmod 0440 "/etc/sudoers.d/${SERVICE_USER}"

if [[ -d "${APP_DIR}/.git" ]]; then
  git -C "$APP_DIR" pull --ff-only
else
  rm -rf "$APP_DIR"
  git clone --depth 1 "$REPO_URL" "$APP_DIR"
fi

chown -R "${SERVICE_USER}:${SERVICE_USER}" "$APP_DIR"
python3 -m venv "${APP_DIR}/.venv"
"${APP_DIR}/.venv/bin/pip" install -q --upgrade pip
"${APP_DIR}/.venv/bin/pip" install -q -r "${APP_DIR}/requirements.txt" segno

SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
ADMIN_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(14))')"

mkdir -p "${APP_DIR}/data" /etc/bind/zones /var/backups/hostpanel
touch /etc/bind/named.conf.nadpanel
grep -qF named.conf.nadpanel /etc/bind/named.conf.local || \
  echo 'include "/etc/bind/named.conf.nadpanel";' >> /etc/bind/named.conf.local

"${APP_DIR}/.venv/bin/python" - <<PY
import sys
sys.path.insert(0, "${APP_DIR}")
from app import database, security
database.init_db()
with database.connect() as conn:
    conn.execute("UPDATE users SET password_hash = ? WHERE username = 'admin'", (security.hash_password("${ADMIN_PASS}"),))
    conn.commit()
PY
chown -R "${SERVICE_USER}:${SERVICE_USER}" "${APP_DIR}/data"

cat > /etc/systemd/system/nadpanel.service <<UNIT
[Unit]
Description=NadPanel Web Hosting Control Panel
After=network.target mariadb.service nginx.service

[Service]
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${APP_DIR}
Environment="HP_NAME=NadPanel"
Environment="HP_SECRET_KEY=${SECRET_KEY}"
Environment="HP_SYSOPS_MODE=local_sudo"
Environment="PYTHONIOENCODING=utf-8"
ExecStart=${APP_DIR}/.venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port ${PANEL_PORT}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

for p in 22/tcp 80/tcp 443/tcp "${PANEL_PORT}/tcp" 53 21/tcp 25/tcp 143/tcp 587/tcp 993/tcp; do
  ufw allow "$p" >/dev/null 2>&1 || true
done
ufw --force enable >/dev/null 2>&1 || true

# Isolate panel SFTP users inside /home/<username> (OpenSSH Chroot Jail)
groupadd -f sftpusers
sed -i 's|.*Subsystem.*sftp.*|Subsystem sftp internal-sftp|' /etc/ssh/sshd_config
cat > /etc/ssh/sshd_config.d/nadpanel_chroot.conf <<'CHROOT'
Match Group sftpusers
    ChrootDirectory /home/%u
    ForceCommand internal-sftp
    AllowTcpForwarding no
    X11Forwarding no
CHROOT
sshd -t && systemctl reload ssh || true

systemctl daemon-reload
systemctl enable --now nginx mariadb named fail2ban opendkim spamassassin nadpanel.service

SERVER_IP="$(hostname -I | awk '{print $1}')"
echo ""
echo "=========================================="
echo "  NadPanel Installed Successfully!        "
echo "=========================================="
echo "  URL      : http://${SERVER_IP}:${PANEL_PORT}"
echo "  Username : admin"
echo "  Password : ${ADMIN_PASS}"
echo "=========================================="
