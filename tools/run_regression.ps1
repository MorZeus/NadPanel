# HostPanel full regression runner.
# Usage: powershell -File tools\run_regression.ps1 [-Mode dev|ssh]
param([ValidateSet("dev","ssh")][string]$Mode = "dev")

$ErrorActionPreference = "Continue"
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root

# Restart the panel server in the requested mode via the scheduled task.
$bat = if ($Mode -eq "ssh") { "tools\run_server_ssh.bat" } else { "tools\run_server_dev.bat" }
Stop-ScheduledTask -TaskName "HostPanelDev" -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
Get-NetTCPConnection -LocalPort 8000 -ErrorAction SilentlyContinue |
    ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 1

$action = New-ScheduledTaskAction -Execute "$root\$bat"
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
if (Get-ScheduledTask -TaskName "HostPanelDev" -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName "HostPanelDev" -Confirm:$false
}
Register-ScheduledTask -TaskName "HostPanelDev" -Action $action -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName "HostPanelDev"
Write-Host "Server started in $Mode mode; waiting for port 8000..."

$up = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Seconds 1
    if (Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue) { $up = $true; break }
}
if (-not $up) { Write-Host "FAIL: server did not start"; exit 1 }

if ($Mode -eq "ssh") {
    $env:HP_SYSOPS_MODE = "ssh"
    $env:HP_SSH_HOST = "192.168.100.137"
    $env:HP_SSH_USER = "netadmin"
} else {
    $env:HP_SYSOPS_MODE = "dev"
    Remove-Item Env:HP_SSH_HOST -ErrorAction SilentlyContinue
    Remove-Item Env:HP_SSH_USER -ErrorAction SilentlyContinue
}

$suites = @(
    "tools\test_auth_flow.py",
    "tools\test_users.py",
    "tools\test_sysops_dev.py",
    "tools\test_domains.py",
    "tools\test_hosting.py",
    "tools\test_files.py",
    "tools\test_admin_views.py",
    "tools\test_ftp.py",
    "tools\test_backup.py",
    "tools\test_sched_backup.py",
    "tools\test_ssl.py",
    "tools\test_quotas.py",
    "tools\test_reseller.py",
    "tools\test_security.py",
    "tools\test_updates.py",
    "tools\test_phase3.py",
    "tools\test_phase4_5.py",
    "tools\test_phase6.py",
    "tools\test_da_parity.py",
    "tools\test_da_extra.py"
)

$failed = 0
foreach ($s in $suites) {
    Write-Host "`n=== $s ===" -ForegroundColor Cyan
    & ".venv\Scripts\python.exe" $s 2>&1 | Select-Object -Last 4
    if ($LASTEXITCODE -ne 0) { $failed++ }
}

Write-Host "`n========================================="
if ($failed -eq 0) { Write-Host "REGRESSION [$Mode]: ALL OK" -ForegroundColor Green }
else { Write-Host "REGRESSION [$Mode]: $failed suite(s) FAILED" -ForegroundColor Red; exit 1 }