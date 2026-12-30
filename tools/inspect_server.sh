#!/usr/bin/env bash
# Inspect the target hosting VM: OS, resources, installed stack.
set -uo pipefail
echo "== OS =="; lsb_release -ds 2>/dev/null || cat /etc/os-release | head -2
echo "== DISK =="; df -h / | tail -1
echo "== MEM =="; free -m | head -2
echo "== SERVICES =="
for s in nginx mariadb mysql php8.1-fpm php-fpm dovecot exim pure-ftpd; do
  if systemctl list-unit-files "${s}.service" >/dev/null 2>&1 && systemctl list-unit-files | grep -q "^${s}.service"; then
    printf '%-15s %s\n' "$s" "$(systemctl is-active "$s" 2>/dev/null)"
  else
    printf '%-15s NOT-INSTALLED\n' "$s"
  fi
done
echo "== BINARIES =="
for b in mkpasswd mysql mariadb nginx doveadm exim4 pure-ftpd php-fpm8.1; do
  command -v "$b" >/dev/null 2>&1 && echo "$b -> $(command -v "$b")" || echo "$b -> missing"
done
echo "== USERS =="
id vmail 2>/dev/null || echo "vmail: missing"
echo "== NGINX SITES =="
ls /etc/nginx/sites-available/ 2>/dev/null || echo "(no sites-available)"
echo "== SUDO =="
sudo -n true 2>/dev/null && echo "NOPASSWD sudo: OK" || echo "NOPASSWD sudo: FAIL"