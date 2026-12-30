@echo off
rem Launch HostPanel locally against the test VM (SSH sysops mode).
cd /d D:\Projects\HostPanel
set HP_ADMIN_USER=admin
set HP_ADMIN_PASS=TestPass123!
set HP_SECRET_KEY=dev-local-secret-key-0123456789
set HP_SYSOPS_MODE=ssh
set HP_SSH_HOST=192.168.100.137
set HP_SSH_USER=netadmin
set PYTHONIOENCODING=utf-8
.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 > data\server.out 2> data\server.err