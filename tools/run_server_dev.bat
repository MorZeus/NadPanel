@echo off
rem Launch HostPanel locally in dev (simulated sysops) mode.
cd /d D:\Projects\HostPanel
set HP_ADMIN_USER=admin
set HP_ADMIN_PASS=TestPass123!
set HP_SECRET_KEY=dev-local-secret-key-0123456789
set HP_SYSOPS_MODE=dev
set PYTHONIOENCODING=utf-8
.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 > data\server.out 2> data\server.err