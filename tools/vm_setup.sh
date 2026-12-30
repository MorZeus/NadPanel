#!/usr/bin/env bash
# HostPanel test-VM bootstrap (Ubuntu 22.04). Installs and configures the
# hosting stack the panel's SSH driver expects. IDEMPOTENT: safe to re-run.
#
# Targets the layout assumed by app/sysops/ssh.py:
#   webroots:      /var/www/<domain>/public_html
#   vhosts:         /etc/nginx/sites-available|enabled/<domain>
#   mysql:          sudo mysql (root unix_socket auth)
#   mail users:     /etc/dovecot/users (passwd-file, SHA512-CRYPT)
#   mail storage:   /var/mail/<domain>/<localpart> (maildir, owned by vmail)
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

echo "== [1/6] apt update =="
apt-get update -qq

echo "== [2/6] install stack =="
apt-get install -y -qq --no-install-recommends \
  nginx mariadb-server \
  php8.1-fpm php8.1-cli php8.1-mysql php8.1-mbstring php8.1-xml php8.1-curl \
  dovecot-imapd dovecot-core
apt-get install -y -qq --no-install-recommends \
  exim4-base exim4-config exim4-daemon-light pure-ftpd openssl whois

echo "== [3/6] vmail system user + shells =="
# pure-ftpd's PAM stack includes pam_shells.so: a user whose shell is not
# listed in /etc/shells is denied authentication. FTP accounts use
# /usr/sbin/nologin, so it must be registered as a valid login shell.
grep -qxF /usr/sbin/nologin /etc/shells 2>/dev/null || echo /usr/sbin/nologin >> /etc/shells
if ! getent group vmail >/dev/null; then
  groupadd --system vmail || true
fi
if ! id vmail >/dev/null 2>&1; then
  useradd --system --gid vmail --home /var/mail --shell /usr/sbin/nologin vmail || true
fi
mkdir -p /var/mail /var/www
chown vmail:vmail /var/mail
chmod 750 /var/mail

echo "== [4/6] dovecot: passwd-file auth + maildir location =="
install -d -m 755 /etc/dovecot
if [ ! -f /etc/dovecot/users ]; then
  : > /etc/dovecot/users
  chmod 640 /etc/dovecot/users
  chown root:dovecot /etc/dovecot/users 2>/dev/null || chown root:root /etc/dovecot/users
fi
cat > /etc/dovecot/conf.d/10-auth.conf <<'EOF'
disable_plaintext_auth = no
auth_mechanisms = plain login
passdb {
  driver = passwd-file
  args = /etc/dovecot/users
}
userdb {
  driver = passwd-file
  args = /etc/dovecot/users
  default_fields = uid=vmail gid=vmail home=/var/mail/%d/%n
}
EOF
cat > /etc/dovecot/conf.d/10-mail.conf <<'EOF'
mail_location = maildir:/var/mail/%d/%n
EOF
cat > /etc/dovecot/conf.d/10-ssl.conf <<'EOF'
ssl = no
EOF
# Listen on all interfaces for IMAP (test VM only). The auth-userdb socket
# belongs inside `service auth`, NOT a service literally named "auth-userdb".
cat > /etc/dovecot/conf.d/10-master.conf <<'EOF'
service imap-login {
  inet_listener imap {
    port = 143
  }
}
service auth {
  unix_listener auth-userdb {
    mode = 0666
    user = vmail
  }
}
EOF
systemctl enable dovecot >/dev/null 2>&1 || true
systemctl restart dovecot

echo "== [5/6] exim4: local delivery to maildir =="
cat > /etc/exim4/update-exim4.conf.conf <<'EOF'
dc_eximconfig_configtype='local'
dc_other_hostnames='localhost'
dc_local_interfaces='127.0.0.1 ; ::1'
dc_readhost=''
dc_relay_domains=''
dc_minimaldns='false'
dc_relay_nets=''
dc_smarthost=''
dc_use_split_config='false'
dc_hide_mailname=''
dc_mailname_in_oh='true'
dc_localdelivery='maildir_home'
EOF
update-exim4.conf
systemctl enable exim4 >/dev/null 2>&1 || true
systemctl restart exim4

echo "== [6/6] nginx + php-fpm + mariadb =="
# Ensure sites-enabled is included (Ubuntu default nginx.conf does this).
mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled
systemctl enable nginx php8.1-fpm mariadb >/dev/null 2>&1 || true
systemctl restart php8.1-fpm
systemctl restart nginx
systemctl restart mariadb

echo "== DONE =="
for s in nginx mariadb php8.1-fpm dovecot exim4; do
  printf '%-15s %s\n' "$s" "$(systemctl is-active "$s")"
done