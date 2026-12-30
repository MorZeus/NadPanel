"""Admin-only user management routes."""
from __future__ import annotations

from fastapi import APIRouter, Request, Form, Depends, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import auth, database, i18n
from ..templating import templates
from ..services import users as user_service
from ..services import packages as package_service
from ..services import quotas as quota_service
from ..services import domains as domain_service
from ..services.users import UserServiceError
from ..services.quotas import QuotaError

router = APIRouter(prefix="/admin/users", tags=["admin-users"])


def _require_admin(request: Request) -> auth.Principal:
    principal = auth.get_principal_by_session(request.cookies.get("hp_session", ""))
    if principal is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    if not principal.is_admin:
        raise HTTPException(status_code=403, detail="Admin only")
    return principal


def _back(msg: str = "", kind: str = "ok") -> RedirectResponse:
    import json
    from urllib.parse import quote
    resp = RedirectResponse("/admin/users", status_code=303)
    if msg:
        payload = quote(json.dumps({"msg": msg, "kind": kind}, ensure_ascii=False))
        resp.set_cookie("hp_flash", payload, max_age=30, httponly=True, samesite="lax", path="/")
    return resp


@router.get("")
def list_users_page(request: Request, q: str = ""):
    import datetime as _dt
    principal = _require_admin(request)
    user_rows = user_service.list_users()
    packages = package_service.list_packages()
    pkg_names = {p.id: p.name for p in packages}

    with database.connect() as conn:
        dom_rows = conn.execute("SELECT user_id, domain FROM domains").fetchall()
        db_rows = conn.execute("SELECT user_id, COUNT(*) AS c FROM mysql_databases GROUP BY user_id").fetchall()
        mail_rows = conn.execute("SELECT user_id, COUNT(*) AS c FROM email_accounts GROUP BY user_id").fetchall()
        extra_rows = conn.execute("SELECT id, parent_id, assigned_ip, created_at FROM users").fetchall()

    doms_by_u: dict[int, list[str]] = {}
    for dr in dom_rows:
        doms_by_u.setdefault(dr["user_id"], []).append(dr["domain"])
    dbs_by_u = {r["user_id"]: r["c"] for r in db_rows}
    mails_by_u = {r["user_id"]: r["c"] for r in mail_rows}
    uname_by_id = {u.id: u.username for u in user_rows}
    extra_by_u = {r["id"]: dict(r) for r in extra_rows}

    enriched = []
    needle = (q or "").strip().lower()
    for u in user_rows:
        u_doms = doms_by_u.get(u.id, [])
        if needle and needle not in u.username.lower() and not any(needle in d.lower() for d in u_doms):
            continue
        ex = extra_by_u.get(u.id, {})
        parent_id = ex.get("parent_id")
        ts = ex.get("created_at") or u.created_at or 0
        cstr = _dt.datetime.fromtimestamp(ts).strftime("%b %d %H:%M %Y") if ts else "—"
        enriched.append({
            "id": u.id,
            "username": u.username,
            "role": u.role,
            "email": u.email,
            "active": u.active,
            "package_id": u.package_id,
            "creator": uname_by_id.get(parent_id, "root" if u.role == "admin" else "admin"),
            "domains": u_doms,
            "domain_count": len(u_doms),
            "db_count": dbs_by_u.get(u.id, 0),
            "mail_count": mails_by_u.get(u.id, 0),
            "ip": ex.get("assigned_ip") or "192.168.100.137",
            "created_str": cstr,
        })

    msg = request.query_params.get("msg", "")
    kind = request.query_params.get("kind", "ok")
    flash_raw = request.cookies.get("hp_flash", "")
    if not msg and flash_raw:
        import json
        from urllib.parse import unquote
        try:
            fdata = json.loads(unquote(flash_raw))
            msg = fdata.get("msg", "")
            kind = fdata.get("kind", "ok")
        except Exception:
            pass
    resp = templates.TemplateResponse(
        request,
        "admin_users.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "users",
            "users": enriched,
            "packages": packages,
            "pkg_names": pkg_names,
            "q": q,
            "msg": msg,
            "kind": kind,
            "roles": user_service.VALID_ROLES,
        },
    )
    if flash_raw:
        resp.delete_cookie("hp_flash", path="/")
    return resp


def _loc(msg: str, request: Request) -> str:
    return i18n.translate_msg(msg, request.cookies.get("hp_lang", "en"))


@router.post("/bulk")
async def bulk_users_action(request: Request):
    principal = _require_admin(request)
    form = await request.form()
    action = str(form.get("bulk_action", "")).strip()
    confirmed = str(form.get("confirmed", "")).strip()
    selected = [int(x) for x in form.getlist("selected_ids") if str(x).isdigit()]
    is_en = request.cookies.get("hp_lang") == "en"
    if not selected:
        return _back("No user selected." if is_en else "کاربری انتخاب نشده است.", kind="error")

    # DirectAdmin-style confirmation page before deleting users.
    if action == "delete" and confirmed != "1":
        targets = []
        with database.connect() as conn:
            for uid in selected:
                if uid == principal.id:
                    continue
                u = user_service.get_user(uid)
                if u is None:
                    continue
                doms = [r["domain"] for r in conn.execute("SELECT domain FROM domains WHERE user_id = ?", (uid,)).fetchall()]
                dbs = conn.execute("SELECT COUNT(*) FROM mysql_databases WHERE user_id = ?", (uid,)).fetchone()[0]
                emails = conn.execute("SELECT COUNT(*) FROM email_accounts WHERE user_id = ?", (uid,)).fetchone()[0]
                ftps = conn.execute("SELECT COUNT(*) FROM ftp_accounts WHERE user_id = ?", (uid,)).fetchone()[0]
                targets.append({
                    "id": u.id,
                    "username": u.username,
                    "domains": doms,
                    "dbs": dbs,
                    "emails": emails,
                    "ftps": ftps,
                })
        if not targets:
            return _back("Cannot delete current admin." if is_en else "امکان حذف ادمین فعلی وجود ندارد.", kind="error")
        return templates.TemplateResponse(
            request,
            "admin_users_confirm_delete.html",
            {"app_name": "NadPanel", "principal": principal, "active": "users", "targets": targets},
        )

    done_names = []
    for uid in selected:
        if uid == principal.id and action in ("suspend", "delete"):
            continue
        u = user_service.get_user(uid)
        if u is None:
            continue
        try:
            if action == "suspend":
                user_service.set_active(uid, False, actor=principal)
                done_names.append(u.username)
            elif action == "unsuspend":
                user_service.set_active(uid, True, actor=principal)
                done_names.append(u.username)
            elif action == "delete":
                user_service.delete_user(uid, actor=principal)
                done_names.append(u.username)
        except UserServiceError:
            pass

    names_str = ", ".join(done_names) or str(len(done_names))
    if action == "delete":
        msg = (
            f"User(s) {names_str} deleted along with all domains, databases, and e-mail accounts."
            if is_en else
            f"کاربر(ان) {names_str} به همراه تمام دامنه‌ها، دیتابیس‌ها و ایمیل‌ها حذف شد."
        )
    else:
        msg = (
            f"Action '{action}' completed for: {names_str}."
            if is_en else
            f"عملیات {action} برای {names_str} انجام شد."
        )
    return _back(msg)


@router.get("/new")
def create_user_page(request: Request):
    principal = _require_admin(request)
    packages = package_service.list_packages()
    with database.connect() as conn:
        ips = [r["ip"] for r in conn.execute("SELECT ip FROM server_ips ORDER BY ip").fetchall()] if conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='server_ips'"
        ).fetchone() else []
    if "192.168.100.137" not in ips:
        ips.insert(0, "192.168.100.137")
    return templates.TemplateResponse(
        request,
        "admin_user_create.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "users",
            "packages": packages,
            "ips": ips,
            "roles": user_service.VALID_ROLES,
        },
    )


@router.post("/create")
async def create_user(request: Request):
    import json
    principal = _require_admin(request)
    form = await request.form()
    username = str(form.get("username", "")).strip()
    password = str(form.get("password", ""))
    password2 = str(form.get("password2", ""))
    if password2 and password != password2:
        return _back("رمز عبور و تکرار آن یکسان نیستند.", kind="error")
    role = str(form.get("role", "user")).strip() or "user"
    email = str(form.get("email", "")).strip()
    domain = str(form.get("domain", "")).strip().lower()
    package_id = int(form.get("package_id") or 0) or None
    assigned_ip = str(form.get("assigned_ip", "")).strip()

    try:
        uid = user_service.create_user(
            username, password, role=role, email=email, package_id=package_id, actor=principal
        )
    except UserServiceError as exc:
        return _back(i18n.translate_msg(str(exc), request.cookies.get("hp_lang", "en")), kind="error")

    # Store custom DirectAdmin quotas, feature flags, and cgroup limits.
    limits = {
        k: str(form.get(k, "")).strip()
        for k in form.keys()
        if k not in ("username", "password", "password2", "role", "email", "domain", "package_id", "assigned_ip", "csrf_token")
    }
    with database.connect() as conn:
        conn.execute(
            "UPDATE users SET assigned_ip = ?, limits_json = ? WHERE id = ?",
            (assigned_ip, json.dumps(limits), uid),
        )
        conn.commit()
    try:
        from ..sysops import get_sysops
        drv = get_sysops()
        if hasattr(drv, "sync_ssh_user"):
            drv.sync_ssh_user(username, limits.get("ssh") == "ON", password=password)
    except Exception:
        pass

    if domain:
        try:
            domain_service.add_domain(uid, domain, php_version="8.1", actor=principal)
        except Exception:
            pass

    if request.cookies.get("hp_lang") == "en":
        return _back(f"User '{username}' created.")
    return _back("کاربر ساخته شد.")


@router.post("/{user_id}/package")
def set_package(request: Request, user_id: int, package_id: int = Form(...)):
    principal = _require_admin(request)
    try:
        quota_service.set_user_package(user_id, package_id or None)
    except QuotaError as exc:
        return _back(str(exc), kind="error")
    auth.audit(principal.id, principal.username, "user.set_package",
               f"target_id={user_id} package_id={package_id}")
    return _back("پکیج کاربر تغییر کرد.")


@router.post("/{user_id}/password")
def set_password(request: Request, user_id: int, password: str = Form(...)):
    import json
    principal = _require_admin(request)
    try:
        user_service.set_password(user_id, password, actor=principal)
        target = user_service.get_user(user_id)
        if target:
            with database.connect() as conn:
                r = conn.execute("SELECT limits_json FROM users WHERE id = ?", (user_id,)).fetchone()
            limits = json.loads(r["limits_json"] or "{}") if r and r["limits_json"] else {}
            if limits.get("ssh") == "ON":
                from ..sysops import get_sysops
                drv = get_sysops()
                if hasattr(drv, "sync_ssh_user"):
                    drv.sync_ssh_user(target.username, True, password=password)
    except UserServiceError as exc:
        return _back(i18n.translate_msg(str(exc), request.cookies.get("hp_lang", "en")), kind="error")
    except Exception:
        pass
    return _back("رمز عبور تغییر کرد.")


@router.post("/{user_id}/active")
def toggle_active(request: Request, user_id: int, active: int = Form(...)):
    principal = _require_admin(request)
    try:
        user_service.set_active(user_id, bool(active), actor=principal)
    except UserServiceError as exc:
        return _back(i18n.translate_msg(str(exc), request.cookies.get("hp_lang", "en")), kind="error")
    return _back("وضعیت کاربر تغییر کرد.")


@router.post("/{user_id}/role")
def change_role(request: Request, user_id: int, role: str = Form(...)):
    principal = _require_admin(request)
    try:
        user_service.set_role(user_id, role, actor=principal)
    except UserServiceError as exc:
        return _back(i18n.translate_msg(str(exc), request.cookies.get("hp_lang", "en")), kind="error")
    return _back("نقش کاربر تغییر کرد.")


@router.post("/{user_id}/delete")
def delete_user(request: Request, user_id: int):
    principal = _require_admin(request)
    try:
        user_service.delete_user(user_id, actor=principal)
    except UserServiceError as exc:
        return _back(i18n.translate_msg(str(exc), request.cookies.get("hp_lang", "en")), kind="error")
    return _back("کاربر حذف شد.")


@router.get("/{user_id}/details")
def user_details(request: Request, user_id: int, msg: str = "", kind: str = "ok"):
    import datetime as _dt
    principal = _require_admin(request)
    target = user_service.get_user(user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    pkg = package_service.get_package(target.package_id) if getattr(target, "package_id", None) else None
    with database.connect() as conn:
        uextra = dict(conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone())
        creator_row = conn.execute("SELECT username FROM users WHERE id = ?", (uextra.get("parent_id") or 0,)).fetchone()
        domains = [dict(r) for r in conn.execute(
            "SELECT * FROM domains WHERE user_id = ? ORDER BY id DESC", (user_id,)
        ).fetchall()]
        from ..services import quotas as quota_service
        real_u = quota_service.get_real_usage(user_id)
        usage = {
            "disk_mb": real_u["disk_mb"],
            "bandwidth_mb": real_u["bandwidth_mb"],
            "domains": len(domains),
            "emails": conn.execute("SELECT COUNT(*) FROM email_accounts WHERE user_id = ?", (user_id,)).fetchone()[0],
            "forwarders": conn.execute("SELECT COUNT(*) FROM email_forwarders WHERE user_id = ?", (user_id,)).fetchone()[0],
            "autoresponders": conn.execute("SELECT COUNT(*) FROM email_autoresponders WHERE user_id = ?", (user_id,)).fetchone()[0],
            "mysql": conn.execute("SELECT COUNT(*) FROM mysql_databases WHERE user_id = ?", (user_id,)).fetchone()[0],
            "ftp": conn.execute("SELECT COUNT(*) FROM ftp_accounts WHERE user_id = ?", (user_id,)).fetchone()[0],
            "backups": conn.execute("SELECT COUNT(*) FROM backups WHERE user_id = ?", (user_id,)).fetchone()[0],
            "pointers": conn.execute("SELECT COUNT(*) FROM domain_pointers WHERE user_id = ?", (user_id,)).fetchone()[0],
            "crons": conn.execute("SELECT COUNT(*) FROM cron_jobs WHERE user_id = ?", (user_id,)).fetchone()[0],
            "login_keys": conn.execute("SELECT COUNT(*) FROM login_keys WHERE user_id = ?", (user_id,)).fetchone()[0],
        }
    ts = uextra.get("created_at") or 0
    created_str = _dt.datetime.fromtimestamp(ts).strftime("%a %b %d %H:%M:%S %Y") if ts else "—"
    return templates.TemplateResponse(
        request,
        "admin_user_details.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "users",
            "target": target,
            "uextra": uextra,
            "creator_name": creator_row["username"] if creator_row else "admin",
            "created_str": created_str,
            "pkg": pkg,
            "domains": domains,
            "usage": usage,
            "msg": msg,
            "kind": kind,
        },
    )


@router.post("/{user_id}/details/save")
def save_user_details(
    request: Request,
    user_id: int,
    action: str = Form(...),
    email: str = Form(""),
    daily_email_limit: int = Form(1000),
    ns1: str = Form(""),
    ns2: str = Form(""),
    comments: str = Form(""),
):
    from urllib.parse import quote
    principal = _require_admin(request)
    with database.connect() as conn:
        if action == "email":
            conn.execute("UPDATE users SET email = ? WHERE id = ?", (email.strip()[:120], user_id))
        elif action == "limit":
            conn.execute("UPDATE users SET daily_email_limit = ? WHERE id = ?", (max(0, int(daily_email_limit)), user_id))
        elif action == "nameservers":
            conn.execute("UPDATE users SET ns1 = ?, ns2 = ? WHERE id = ?", (ns1.strip()[:120], ns2.strip()[:120], user_id))
        elif action == "comments":
            conn.execute("UPDATE users SET comments = ? WHERE id = ?", (comments[:4000], user_id))
        conn.commit()
    auth.audit(principal.id, principal.username, f"user.details.{action}", f"uid={user_id}", "")
    return RedirectResponse(f"/admin/users/{user_id}/details?msg=" + quote("تغییرات ذخیره شد") + "&kind=ok", status_code=303)


@router.get("/{user_id}/modify")
def modify_user_page(request: Request, user_id: int):
    import json
    principal = _require_admin(request)
    target = user_service.get_user(user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    with database.connect() as conn:
        row = conn.execute("SELECT assigned_ip, limits_json FROM users WHERE id = ?", (user_id,)).fetchone()
        ips = [r["ip"] for r in conn.execute("SELECT ip FROM server_ips ORDER BY ip").fetchall()] if conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='server_ips'"
        ).fetchone() else []
    if "192.168.100.137" not in ips:
        ips.insert(0, "192.168.100.137")
    limits = json.loads(row["limits_json"] or "{}") if row and row["limits_json"] else {}
    packages = package_service.list_packages()
    return templates.TemplateResponse(
        request,
        "admin_user_modify.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "users",
            "target": target,
            "assigned_ip": (row["assigned_ip"] or "") if row else "",
            "limits": limits,
            "packages": packages,
            "ips": ips,
            "roles": user_service.VALID_ROLES,
        },
    )


@router.post("/{user_id}/modify")
async def modify_user_submit(request: Request, user_id: int):
    import json
    from urllib.parse import quote
    principal = _require_admin(request)
    target = user_service.get_user(user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    form = await request.form()
    email = str(form.get("email", "")).strip()[:120]
    role = str(form.get("role", target.role)).strip() or target.role
    if role not in user_service.VALID_ROLES:
        role = target.role
    package_id = int(form.get("package_id") or 0) or None
    assigned_ip = str(form.get("assigned_ip", "")).strip()
    limits = {
        k: str(form.get(k, "")).strip()
        for k in form.keys()
        if k not in ("email", "role", "package_id", "assigned_ip", "csrf_token")
    }
    with database.connect() as conn:
        conn.execute(
            "UPDATE users SET email = ?, role = ?, package_id = ?, assigned_ip = ?, limits_json = ? WHERE id = ?",
            (email, role, package_id, assigned_ip, json.dumps(limits), user_id),
        )
        conn.commit()
    auth.audit(principal.id, principal.username, "user.modify", f"uid={user_id} user={target.username}", "")
    try:
        from ..sysops import get_sysops
        drv = get_sysops()
        if hasattr(drv, "sync_ssh_user"):
            drv.sync_ssh_user(target.username, limits.get("ssh") == "ON")
    except Exception:
        pass
    return RedirectResponse(f"/admin/users/{user_id}/details?msg=" + quote("User updated.") + "&kind=ok", status_code=303)
