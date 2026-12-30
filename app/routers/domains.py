"""Domain management routes (per-user)."""
from __future__ import annotations

import re
import time
from urllib.parse import quote

from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import auth, database, deps, security
from ..services import domains as domain_service
from ..services.domains import DomainServiceError
from ..sysops import get_sysops
from ..sysops.nginx_conf import VhostSpec, render_vhost

router = APIRouter(prefix="/domains", tags=["domains"])
from ..templating import templates


def _require_user(request: Request) -> auth.Principal:
    principal = auth.get_principal_by_session(request.cookies.get("hp_session", ""))
    if principal is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return principal


def _back(msg: str = "", kind: str = "ok") -> RedirectResponse:
    return RedirectResponse(f"/domains?msg={quote(msg)}&kind={kind}", status_code=303)


@router.get("")
def domains_page(request: Request):
    principal = _require_user(request)
    rows = domain_service.list_domains(user_id=principal.id)
    with database.connect() as conn:
        redirects = [dict(r) for r in conn.execute(
            "SELECT r.*, d.domain FROM domain_redirects r JOIN domains d ON d.id = r.domain_id"
            " WHERE r.user_id = ? ORDER BY r.id DESC",
            (principal.id,),
        ).fetchall()]
        pointers = [dict(p) for p in conn.execute(
            "SELECT p.*, d.domain FROM domain_pointers p JOIN domains d ON d.id = p.domain_id"
            " WHERE p.user_id = ? ORDER BY p.id DESC",
            (principal.id,),
        ).fetchall()]
        protected_dirs = [dict(r) for r in conn.execute(
            "SELECT * FROM protected_dirs WHERE user_id = ? ORDER BY id DESC", (principal.id,)
        ).fetchall()]
        hotlinks = [dict(r) for r in conn.execute(
            "SELECT * FROM hotlink_rules WHERE user_id = ? ORDER BY id DESC", (principal.id,)
        ).fetchall()]
        mime_types = [dict(r) for r in conn.execute(
            "SELECT * FROM mime_types WHERE user_id = ? ORDER BY id DESC", (principal.id,)
        ).fetchall()]
    msg = request.query_params.get("msg", "")
    kind = request.query_params.get("kind", "ok")
    return templates.TemplateResponse(
        request,
        "domains.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "domains",
            "domains": rows,
            "redirects": redirects,
            "pointers": pointers,
            "protected_dirs": protected_dirs,
            "hotlinks": hotlinks,
            "mime_types": mime_types,
            "msg": msg,
            "kind": kind,
        },
    )


@router.post("/create")
def create_domain(request: Request, domain: str = Form(...), php_version: str = Form("8.1")):
    principal = _require_user(request)
    try:
        domain_service.add_domain(principal.id, domain, php_version=php_version, actor=principal)
    except DomainServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("دامنه اضافه شد.")


@router.post("/{domain_id}/ssl")
def set_ssl(request: Request, domain_id: int, ssl_mode: str = Form(...),
            email: str = Form("")):
    principal = _require_user(request)
    _check_owner(principal, domain_id)
    try:
        domain_service.set_ssl_mode(domain_id, ssl_mode, actor=principal, email=email)
    except DomainServiceError as exc:
        return _back(str(exc), kind="error")
    except Exception as exc:  # driver errors (SshError, cert issuance failures)
        return _back(f"خطا در SSL: {exc}", kind="error")
    return _back("حالت SSL تغییر کرد.")


@router.post("/{domain_id}/delete")
def delete_domain(request: Request, domain_id: int):
    principal = _require_user(request)
    _check_owner(principal, domain_id)
    try:
        domain_service.remove_domain(domain_id, actor=principal)
    except DomainServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("دامنه حذف شد.")


@router.post("/subdomains/create")
def create_subdomain(request: Request, domain_id: int = Form(...), sublabel: str = Form(...), php_version: str = Form("8.1")):
    principal = _require_user(request)
    _check_owner(principal, domain_id)
    parent = domain_service.get_domain(domain_id)
    clean_sub = (sublabel or "").strip().lower()
    if not re.match(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", clean_sub):
        return _back("نام زیردامنه نامعتبر است.", kind="error")
    fqdn = f"{clean_sub}.{parent.domain}"
    try:
        domain_service.add_domain(principal.id, fqdn, php_version=php_version, actor=principal)
    except DomainServiceError as exc:
        return _back(str(exc), kind="error")
    return _back(f"زیردامنه {fqdn} ساخته شد.")


@router.post("/{domain_id}/php")
def change_php_version(request: Request, domain_id: int, php_version: str = Form(...)):
    principal = _require_user(request)
    _check_owner(principal, domain_id)
    if php_version not in ("7.4", "8.1", "8.2", "8.3"):
        return _back("نسخه PHP نامعتبر است.", kind="error")
    row = domain_service.get_domain(domain_id)
    with database.connect() as conn:
        conn.execute("UPDATE domains SET php_version = ? WHERE id = ?", (php_version, domain_id))
        conn.commit()
    try:
        vhost_txt = render_vhost(VhostSpec(domain=row.domain, docroot=row.docroot, php_version=php_version, ssl_mode=row.ssl_mode))
        get_sysops().write_vhost(row.domain, vhost_txt)
        get_sysops().reload_webserver()
    except Exception:
        pass
    auth.audit(principal.id, principal.username, "domain.php", f"{row.domain}={php_version}", "")
    return _back(f"نسخه PHP دامنه {row.domain} به {php_version} تغییر کرد.")


@router.post("/redirects/create")
def create_redirect(
    request: Request,
    domain_id: int = Form(...),
    source_path: str = Form("/"),
    target_url: str = Form(...),
    code: int = Form(301),
):
    principal = _require_user(request)
    _check_owner(principal, domain_id)
    src = (source_path or "/").strip()
    if not src.startswith("/"):
        src = "/" + src
    tgt = (target_url or "").strip()
    if not (tgt.startswith("http://") or tgt.startswith("https://")):
        return _back("آدرس مقصد باید با http:// یا https:// شروع شود.", kind="error")
    if code not in (301, 302):
        code = 301
    with database.connect() as conn:
        conn.execute(
            "INSERT INTO domain_redirects (user_id, domain_id, source_path, target_url, code, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (principal.id, domain_id, src[:200], tgt[:500], code, time.time()),
        )
        conn.commit()
    return _back("ریدایرکت اضافه شد.")


@router.post("/redirects/{rid}/delete")
def delete_redirect(request: Request, rid: int):
    principal = _require_user(request)
    with database.connect() as conn:
        conn.execute("DELETE FROM domain_redirects WHERE id = ? AND user_id = ?", (rid, principal.id))
        conn.commit()
    return _back("ریدایرکت حذف شد.")


@router.post("/pointers/create")
def create_pointer(request: Request, domain_id: int = Form(...), alias_domain: str = Form(...)):
    principal = _require_user(request)
    _check_owner(principal, domain_id)
    alias = (alias_domain or "").strip().lower()
    if not security.is_valid_domain(alias):
        return _back("دامنه آلیاس نامعتبر است.", kind="error")
    try:
        with database.connect() as conn:
            conn.execute(
                "INSERT INTO domain_pointers (user_id, domain_id, alias_domain, created_at) VALUES (?, ?, ?, ?)",
                (principal.id, domain_id, alias, time.time()),
            )
            conn.commit()
    except Exception:
        return _back("این دامنه قبلاً ثبت شده است.", kind="error")
    return _back(f"دامنه آلیاس {alias} متصل شد.")


@router.post("/pointers/{pid}/delete")
def delete_pointer(request: Request, pid: int):
    principal = _require_user(request)
    with database.connect() as conn:
        conn.execute("DELETE FROM domain_pointers WHERE id = ? AND user_id = ?", (pid, principal.id))
        conn.commit()
    return _back("دامنه آلیاس حذف شد.")


@router.post("/protected-dirs/create")
def create_protected_dir(
    request: Request,
    domain: str = Form(...),
    rel_path: str = Form("/admin"),
    auth_user: str = Form(...),
    auth_pass: str = Form(...),
):
    principal = _require_user(request)
    dom = domain.strip().lower()
    rp = "/" + (rel_path or "/").strip().lstrip("/")
    if not security.is_valid_username(auth_user.strip().lower()) or len(auth_pass) < 6:
        return _back("نام کاربری یا رمز عبور (حداقل ۶ کاراکتر) نامعتبر است.", kind="error")
    phash = security.hash_password(auth_pass)
    with database.connect() as conn:
        conn.execute(
            "INSERT INTO protected_dirs (user_id, domain, rel_path, auth_user, pass_hash, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(user_id, domain, rel_path) DO UPDATE SET auth_user=excluded.auth_user, pass_hash=excluded.pass_hash",
            (principal.id, dom, rp[:200], auth_user.strip().lower(), phash, time.time()),
        )
        conn.commit()
    return _back(f"پوشه {rp} روی {dom} با رمز محافظت شد.")


@router.post("/protected-dirs/{pid}/delete")
def delete_protected_dir(request: Request, pid: int):
    principal = _require_user(request)
    with database.connect() as conn:
        conn.execute("DELETE FROM protected_dirs WHERE id = ? AND user_id = ?", (pid, principal.id))
        conn.commit()
    return _back("محافظت رمز پوشه حذف شد.")


@router.post("/hotlink/save")
def save_hotlink(
    request: Request,
    domain: str = Form(...),
    enabled: str = Form("0"),
    allow_blank: str = Form("1"),
    allowed_hosts: str = Form(""),
    extensions: str = Form("jpg,jpeg,png,gif,svg"),
    redirect_url: str = Form(""),
):
    principal = _require_user(request)
    dom = domain.strip().lower()
    with database.connect() as conn:
        conn.execute(
            "INSERT INTO hotlink_rules (user_id, domain, enabled, allow_blank, allowed_hosts, extensions, redirect_url, updated_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(domain) DO UPDATE SET enabled=excluded.enabled, allow_blank=excluded.allow_blank,"
            " allowed_hosts=excluded.allowed_hosts, extensions=excluded.extensions, redirect_url=excluded.redirect_url, updated_at=excluded.updated_at",
            (principal.id, dom, 1 if enabled == "1" else 0, 1 if allow_blank == "1" else 0,
             allowed_hosts.strip()[:500], extensions.strip()[:200] or "jpg,jpeg,png,gif,svg", redirect_url.strip()[:300], time.time()),
        )
        conn.commit()
    return _back(f"تنظیمات Hotlink Protection برای {dom} ذخیره شد.")


@router.post("/mime-types/create")
def create_mime_type(request: Request, mime_type: str = Form(...), extensions: str = Form(...)):
    principal = _require_user(request)
    mt = mime_type.strip().lower()
    ext = extensions.strip().lower()
    if "/" not in mt or not ext:
        return _back("فرمت MIME Type یا پسوند نامعتبر است.", kind="error")
    with database.connect() as conn:
        conn.execute(
            "INSERT INTO mime_types (user_id, mime_type, extensions, created_at) VALUES (?, ?, ?, ?)"
            " ON CONFLICT(user_id, mime_type) DO UPDATE SET extensions=excluded.extensions",
            (principal.id, mt[:120], ext[:120], time.time()),
        )
        conn.commit()
    return _back("MIME Type ثبت شد.")


@router.post("/mime-types/{mid}/delete")
def delete_mime_type(request: Request, mid: int):
    principal = _require_user(request)
    with database.connect() as conn:
        conn.execute("DELETE FROM mime_types WHERE id = ? AND user_id = ?", (mid, principal.id))
        conn.commit()
    return _back("MIME Type حذف شد.")


@router.post("/custom-nginx/save")
def save_custom_nginx(request: Request, domain_id: int = Form(...), directives: str = Form("")):
    principal = deps.require_admin(request)
    row = domain_service.get_domain(domain_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Domain not found")
    clean_dir = (directives or "").strip()[:4000]
    with database.connect() as conn:
        conn.execute("UPDATE domains SET custom_nginx = ? WHERE id = ?", (clean_dir, domain_id))
        conn.commit()
    try:
        extra_lines = [ln.strip() for ln in clean_dir.splitlines() if ln.strip()]
        vhost_txt = render_vhost(VhostSpec(
            domain=row.domain, docroot=row.docroot, php_version=row.php_version,
            ssl_mode=row.ssl_mode, extra=extra_lines,
        ))
        get_sysops().write_vhost(row.domain, vhost_txt)
        get_sysops().reload_webserver()
    except Exception as exc:
        return _back(f"خطا در اعمال Vhost: {exc}", kind="error")
    auth.audit(principal.id, principal.username, "domain.custom_nginx", row.domain, "")
    return _back(f"تنظیمات سفارشی Nginx برای {row.domain} ذخیره شد.")


def _check_owner(principal: auth.Principal, domain_id: int) -> None:
    row = domain_service.get_domain(domain_id)
    if row is None or (row.user_id != principal.id and not principal.is_admin):
        raise HTTPException(status_code=404, detail="Domain not found")


@router.get("/stats")
def domain_stats_page(request: Request, domain: str = "", log: str = "access", msg: str = "", kind: str = "ok"):
    import shlex
    from .. import config
    from ..sysops import get_sysops
    principal = _require_user(request)
    rows = domain_service.list_domains(user_id=principal.id)
    stats = []
    drv = get_sysops()
    for r in rows:
        disk = "0 MB"
        if config.SYSOPS_MODE == "ssh":
            try:
                _, out, _ = drv._exec(f"du -sh {shlex.quote('/var/www/' + r.domain)} 2>/dev/null | cut -f1", sudo=True, check=False)
                disk = out.strip() or "0"
            except Exception:
                disk = "—"
        stats.append({"domain": r.domain, "php_version": r.php_version, "ssl_mode": r.ssl_mode, "disk": disk})

    log_text = ""
    selected_domain = domain.strip().lower()
    log_type = "error" if log == "error" else "access"
    owned_names = {r.domain for r in rows}
    if selected_domain and selected_domain in owned_names:
        if config.SYSOPS_MODE == "ssh":
            try:
                log_file = f"/var/log/nginx/{selected_domain}.{log_type}.log"
                _, out, _ = drv._exec(f"tail -n 30 {shlex.quote(log_file)} 2>/dev/null || true", sudo=True, check=False)
                log_text = out
            except Exception as exc:
                log_text = str(exc)
        else:
            log_text = f"[dev] Sample {log_type} log for {selected_domain}"
    return templates.TemplateResponse(
        request,
        "domain_stats.html",
        {"app_name": "NadPanel", "principal": principal, "active": "domains",
         "stats": stats, "selected_domain": selected_domain, "log_type": log_type,
         "log_text": log_text, "msg": msg, "kind": kind},
    )


@router.post("/error-pages")
def save_error_page(request: Request, domain: str = Form(...), code: str = Form(...), html_content: str = Form("")):
    from urllib.parse import quote
    from ..services import files as file_service
    principal = _require_user(request)
    domain = domain.strip().lower()
    if code not in ("401", "403", "404", "500"):
        return RedirectResponse("/domains/stats?msg=Invalid+error+code&kind=error", status_code=303)
    owned = {r.domain for r in domain_service.list_domains(user_id=principal.id)}
    if domain not in owned:
        return RedirectResponse("/domains/stats?msg=Access+denied&kind=error", status_code=303)
    try:
        file_service.write_text(principal.username, f"domains/{domain}/public_html/{code}.html", html_content)
        auth.audit(principal.id, principal.username, "domain.error_page", f"{domain}/{code}.html", "")
    except Exception as exc:
        return RedirectResponse(f"/domains/stats?msg={quote(str(exc))}&kind=error", status_code=303)
    return RedirectResponse(f"/domains/stats?domain={quote(domain)}&msg=Error+page+{code}.html+saved.&kind=ok", status_code=303)