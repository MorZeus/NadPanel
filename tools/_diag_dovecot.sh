#!/usr/bin/env bash
echo "== grep auth-userdb =="
sudo -n grep -rn "auth-userdb" /etc/dovecot/ 2>/dev/null | head -10
echo "== conf.d listing =="
ls -la /etc/dovecot/conf.d/
echo "== dovecot.conf includes =="
sudo -n grep -n "include" /etc/dovecot/dovecot.conf /etc/dovecot/conf.d/*.conf 2>/dev/null | head -20
echo "== my 10-master.conf =="
cat /etc/dovecot/conf.d/10-master.conf 2>/dev/null