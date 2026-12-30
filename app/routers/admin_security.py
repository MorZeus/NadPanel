"""Admin Security Center: UFW firewall, Fail2Ban Brute-Force Monitor, and server hardening."""
from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Request, Form
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import auth, database, deps
from ..sysops import get_sysops

router = APIRouter(prefix="/admin/security", tags=["admin-security"])
from ..templating import templates


@router.get("")
def security_page(request: Request, msg: str = "", kind: str = "ok"):
    principal = deps.require_admin(request)
    overview = get_sysops().security_overview()
    with database.connect() as conn:
        modsec_row = conn.execute("SELECT value FROM panel_settings WHERE key = 'modsec_engine'").fetchone()
        modsec_skips = [dict(r) for r in conn.execute("SELECT * FROM modsec_skips ORDER BY id DESC").fetchall()]
    return templates.TemplateResponse(
        request,
        "admin_security.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "security",
            "sec": overview,
            "modsec_engine": modsec_row["value"] if modsec_row else "On",
            "modsec_skips": modsec_skips,
            "msg": msg,
            "kind": kind,
        },
    )


@router.post("/harden")
def harden_server(request: Request):
    principal = deps.require_admin(request)
    try:
        actions = get_sysops().apply_server_hardening()
        auth.audit(principal.id, principal.username, "security.harden", "; ".join(actions), request.client.host if request.client else "")
        return RedirectResponse("/admin/security?msg=" + quote("سخت‌سازی سرور اعمال شد: " + " | ".join(actions)) + "&kind=ok", status_code=303)
    except Exception as exc:
        return RedirectResponse("/admin/security?msg=" + quote(str(exc)) + "&kind=error", status_code=303)


@router.post("/firewall/allow")
def firewall_allow(request: Request, port: int = Form(...), proto: str = Form("tcp"), source_ip: str = Form("")):
    principal = deps.require_admin(request)
    try:
        get_sysops().firewall_allow(port, proto, source_ip)
        auth.audit(principal.id, principal.username, "firewall.allow", f"{port}/{proto} from {source_ip or 'any'}", request.client.host if request.client else "")
        return RedirectResponse("/admin/security?msg=" + quote(f"پورت {port}/{proto} باز شد") + "&kind=ok", status_code=303)
    except Exception as exc:
        return RedirectResponse("/admin/security?msg=" + quote(str(exc)) + "&kind=error", status_code=303)


@router.post("/firewall/deny-ip")
def firewall_deny_ip(request: Request, ip: str = Form(...)):
    principal = deps.require_admin(request)
    try:
        get_sysops().firewall_deny_ip(ip)
        auth.audit(principal.id, principal.username, "firewall.deny", ip, request.client.host if request.client else "")
        return RedirectResponse("/admin/security?msg=" + quote(f"IP {ip} مسدود شد") + "&kind=ok", status_code=303)
    except Exception as exc:
        return RedirectResponse("/admin/security?msg=" + quote(str(exc)) + "&kind=error", status_code=303)


@router.post("/firewall/delete/{rule_num}")
def firewall_delete(request: Request, rule_num: int):
    principal = deps.require_admin(request)
    try:
        get_sysops().firewall_delete_rule(rule_num)
        auth.audit(principal.id, principal.username, "firewall.delete", f"rule={rule_num}", request.client.host if request.client else "")
        return RedirectResponse("/admin/security?msg=" + quote("قانون فایروال حذف شد") + "&kind=ok", status_code=303)
    except Exception as exc:
        return RedirectResponse("/admin/security?msg=" + quote(str(exc)) + "&kind=error", status_code=303)


@router.post("/fail2ban/unban")
def fail2ban_unban(request: Request, jail: str = Form(...), ip: str = Form(...)):
    principal = deps.require_admin(request)
    try:
        get_sysops().fail2ban_unban(jail, ip)
        auth.audit(principal.id, principal.username, "fail2ban.unban", f"{jail}:{ip}", request.client.host if request.client else "")
        return RedirectResponse("/admin/security?msg=" + quote(f"IP {ip} از {jail} آزاد شد") + "&kind=ok", status_code=303)
    except Exception as exc:
        return RedirectResponse("/admin/security?msg=" + quote(str(exc)) + "&kind=error", status_code=303)


@router.post("/modsec/toggle")
def modsec_toggle(request: Request, engine: str = Form("On")):
    import time
    principal = deps.require_admin(request)
    val = "On" if engine == "On" else "Off"
    with database.connect() as conn:
        conn.execute(
            "INSERT INTO panel_settings (key, value, updated_at) VALUES ('modsec_engine', ?, ?)"
            " ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (val, time.time()),
        )
        conn.commit()
    auth.audit(principal.id, principal.username, "modsec.toggle", val, "")
    return RedirectResponse("/admin/security?msg=" + quote(f"فایروال وب ModSecurity روی {val} تنظیم شد") + "&kind=ok", status_code=303)


@router.post("/modsec/skip")
def modsec_skip_add(request: Request, rule_id: str = Form(...), comment: str = Form("")):
    import re, time
    principal = deps.require_admin(request)
    rid = rule_id.strip()
    if not re.match(r"^[0-9]{3,10}(-[0-9]{3,10})?$", rid):
        return RedirectResponse("/admin/security?msg=" + quote("شناسه Rule نامعتبر است") + "&kind=error", status_code=303)
    with database.connect() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO modsec_skips (rule_id, comment, created_at) VALUES (?, ?, ?)",
            (rid, comment.strip()[:200], time.time()),
        )
        conn.commit()
    return RedirectResponse("/admin/security?msg=" + quote(f"Rule {rid} به لیست استثناء اضافه شد") + "&kind=ok", status_code=303)


@router.post("/modsec/skip/{sid}/delete")
def modsec_skip_delete(request: Request, sid: int):
    deps.require_admin(request)
    with database.connect() as conn:
        conn.execute("DELETE FROM modsec_skips WHERE id = ?", (sid,))
        conn.commit()
    return RedirectResponse("/admin/security?msg=" + quote("استثناء حذف شد") + "&kind=ok", status_code=303)


@router.post("/scan")
def malware_scan(request: Request):
    from .. import config
    from ..sysops import get_sysops
    principal = deps.require_admin(request)
    findings = []
    if config.SYSOPS_MODE in ("ssh", "local_sudo"):
        drv = get_sysops()
        _, out, _ = drv._exec(
            "grep -rnE '(eval\\(base64_decode|shell_exec\\(|passthru\\(|system\\(\\$_)' /var/www/*/public_html 2>/dev/null | head -n 20 || true",
            sudo=True, check=False,
        )
        _, perm_out, _ = drv._exec(
            "find /var/www/*/public_html -perm -0002 2>/dev/null | head -n 20 || true",
            sudo=True, check=False,
        )
        for ln in out.splitlines():
            if ln.strip():
                findings.append("PHP-Pattern: " + ln.strip()[:120])
        for ln in perm_out.splitlines():
            if ln.strip():
                findings.append("World-Writable (777): " + ln.strip()[:120])
    auth.audit(principal.id, principal.username, "security.malware_scan", f"findings={len(findings)}", "")
    if not findings:
        return RedirectResponse("/admin/security?msg=" + quote("Malware & Permission Scan: Clean (0 issues found).") + "&kind=ok", status_code=303)
    return RedirectResponse("/admin/security?msg=" + quote("Scan findings: " + " | ".join(findings[:5])) + "&kind=error", status_code=303)
