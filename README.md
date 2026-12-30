# NadPanel

**NadPanel** is a free, open-source, lightweight **DirectAdmin-class Web Hosting Control Panel** built with **FastAPI**, **Python 3**, **SQLite**, and direct Linux service management (`Nginx`, `MariaDB`, `PHP-FPM`, `Bind9`, `Exim4`, `Dovecot`, `Pure-FTPd`, `Redis`, `OpenDKIM`, `SpamAssassin`, `UFW`, `Fail2Ban`, and `Certbot`).

## One-Line Installation (Ubuntu 22.04+ / Debian 12+)

```bash
curl -fsSL https://raw.githubusercontent.com/<YOUR_GITHUB_USER>/NadPanel/main/install.sh | sudo bash
```

## Key Features
- **3-Tier Access Hierarchy:** Admin Level, Reseller Level, User Level + Login-as (Impersonation)
- **Domain & SSL Management:** Nginx vhosts, PHP version switching, Subdomains, Redirects, Domain Pointers, Let's Encrypt (`--webroot`), Self-Signed, Custom SSL
- **Real DNS Server (`Bind9`):** Zone editor, `named-checkzone` validation, `rndc reload`, and Multi-Server DNS clustering
- **Full Mail Stack:** Exim4 + Dovecot mailboxes, Forwarders, Autoresponders, Vacation, Catch-All, SPF/DMARC, 2048-bit OpenDKIM generator, SpamAssassin, and built-in IMAP/SMTP Webmail
- **File Manager & Code Editor:** Confined per-user & per-domain webroot browser, multi-upload, Zip/Extract, Chmod, and line-numbered code editor
- **Databases & Developer Tools:** MySQL/MariaDB manager with built-in SQL Explorer, Git Manager (`clone`/`pull`), isolated per-user Redis (Unix socket), Cron Jobs, and safe Web Terminal
- **Backups & Security:** Full portable `.tar.gz` account backup & restore (TarSlip-safe), scheduled backups, 2FA (offline SVG QR), 3-attempt lockout, Brute-Force protection, Malware/Permission scanner, UFW & Fail2Ban
- **Modern UX:** Bilingual (**English / Persian** RTL & LTR), Obsidian Dark Mode, Mobile Bottom Nav & Responsive Drawer

## License
MIT License — see [LICENSE](LICENSE).
