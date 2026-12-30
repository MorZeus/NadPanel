"""Email management routes: mailboxes, forwarders, autoresponders, SPF/DMARC, and admin mail queue."""
from __future__ import annotations

import time
from urllib.parse import quote

from fastapi import APIRouter, Request, Form, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import auth, database, deps, security
from ..services import domains as domain_service
from ..services import mail as mail_service
from ..services.mail import MailServiceError
from ..sysops import get_sysops

router = APIRouter(prefix="/mail", tags=["mail"])
from ..templating import templates


def _back(msg: str = "", kind: str = "ok") -> RedirectResponse:
    return RedirectResponse(f"/mail?msg={quote(msg)}&kind={kind}", status_code=303)


@router.get("")
def mail_page(request: Request):
    principal = deps.require_login(request)
    rows = mail_service.list_mailboxes(user_id=principal.id)
    domains = domain_service.list_domains(user_id=principal.id)
    with database.connect() as conn:
        forwarders = [dict(r) for r in conn.execute(
            "SELECT * FROM email_forwarders WHERE user_id = ? ORDER BY id DESC", (principal.id,)
        ).fetchall()]
        autoresponders = [dict(r) for r in conn.execute(
            "SELECT * FROM email_autoresponders WHERE user_id = ? ORDER BY id DESC", (principal.id,)
        ).fetchall()]
        catchalls = [dict(r) for r in conn.execute(
            "SELECT * FROM mail_catchall WHERE user_id = ? ORDER BY id DESC", (principal.id,)
        ).fetchall()]
        vacations = [dict(r) for r in conn.execute(
            "SELECT * FROM mail_vacations WHERE user_id = ? ORDER BY id DESC", (principal.id,)
        ).fetchall()]
        spam_filters = [dict(r) for r in conn.execute(
            "SELECT * FROM mail_spam_filters WHERE user_id = ? ORDER BY id DESC", (principal.id,)
        ).fetchall()]
    queue = get_sysops().mail_queue() if principal.is_admin else []
    msg = request.query_params.get("msg", "")
    kind = request.query_params.get("kind", "ok")
    return templates.TemplateResponse(
        request,
        "mail.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "mail",
            "mailboxes": rows,
            "domains": domains,
            "forwarders": forwarders,
            "autoresponders": autoresponders,
            "catchalls": catchalls,
            "vacations": vacations,
            "spam_filters": spam_filters,
            "queue": queue,
            "msg": msg,
            "kind": kind,
        },
    )


@router.post("/create")
def create_mail(request: Request, address: str = Form(...), password: str = Form(""), quota_mb: int = Form(0)):
    principal = deps.require_login(request)
    try:
        mail_service.create_mailbox(principal.id, address, password=password, quota_mb=quota_mb, actor=principal)
    except MailServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("ایمیل ساخته شد.")


@router.post("/{mail_id}/delete")
def delete_mail(request: Request, mail_id: int):
    principal = deps.require_login(request)
    row = mail_service.get_mailbox(mail_id)
    if row is None or row.user_id != principal.id:
        raise HTTPException(status_code=404, detail="Not found")
    try:
        mail_service.remove_mailbox(mail_id, actor=principal)
    except MailServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("ایمیل حذف شد.")


@router.post("/forwarders/create")
def create_forwarder(request: Request, source_address: str = Form(...), destination_address: str = Form(...)):
    principal = deps.require_login(request)
    src = source_address.strip().lower()
    dst = destination_address.strip().lower()
    if not security.is_valid_email(src) or not security.is_valid_email(dst):
        return _back("آدرس ایمیل مبدا یا مقصد نامعتبر است.", kind="error")
    try:
        with database.connect() as conn:
            conn.execute(
                "INSERT INTO email_forwarders (user_id, source_address, destination_address, created_at)"
                " VALUES (?, ?, ?, ?)",
                (principal.id, src, dst, time.time()),
            )
            conn.commit()
    except Exception:
        return _back("این فورواردر قبلاً ثبت شده است.", kind="error")
    auth.audit(principal.id, principal.username, "mail.forwarder.create", f"{src}->{dst}", "")
    return _back("فورواردر ایمیل ثبت شد.")


@router.post("/forwarders/{fid}/delete")
def delete_forwarder(request: Request, fid: int):
    principal = deps.require_login(request)
    with database.connect() as conn:
        conn.execute("DELETE FROM email_forwarders WHERE id = ? AND user_id = ?", (fid, principal.id))
        conn.commit()
    return _back("فورواردر حذف شد.")


@router.post("/autoresponders/create")
def create_autoresponder(request: Request, address: str = Form(...), subject: str = Form(...), body: str = Form(...)):
    principal = deps.require_login(request)
    addr = address.strip().lower()
    if not security.is_valid_email(addr):
        return _back("آدرس ایمیل نامعتبر است.", kind="error")
    with database.connect() as conn:
        conn.execute(
            "INSERT INTO email_autoresponders (user_id, address, subject, body, enabled, created_at)"
            " VALUES (?, ?, ?, ?, 1, ?)"
            " ON CONFLICT(user_id, address) DO UPDATE SET subject=excluded.subject, body=excluded.body, enabled=1",
            (principal.id, addr, subject.strip()[:200], body.strip()[:2000], time.time()),
        )
        conn.commit()
    return _back("پاسخگوی خودکار ثبت شد.")


@router.post("/autoresponders/{aid}/delete")
def delete_autoresponder(request: Request, aid: int):
    principal = deps.require_login(request)
    with database.connect() as conn:
        conn.execute("DELETE FROM email_autoresponders WHERE id = ? AND user_id = ?", (aid, principal.id))
        conn.commit()
    return _back("پاسخگوی خودکار حذف شد.")


@router.post("/dns-auth/apply")
def apply_spf_dmarc(request: Request, domain: str = Form(...)):
    principal = deps.require_login(request)
    dom = domain.strip().lower()
    owned = [d.domain for d in domain_service.list_domains(user_id=principal.id)]
    if dom not in owned and not principal.is_admin:
        raise HTTPException(status_code=403, detail="Domain not owned")
    now = time.time()
    records = [
        (dom, "@", "TXT", "v=spf1 a mx ~all", 3600, 0, now),
        (dom, "_dmarc", "TXT", f"v=DMARC1; p=quarantine; rua=mailto:postmaster@{dom}", 3600, 0, now),
    ]
    with database.connect() as conn:
        for r in records:
            conn.execute(
                "INSERT OR IGNORE INTO dns_records (domain, name, type, value, ttl, priority, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?)",
                r,
            )
        conn.commit()
    auth.audit(principal.id, principal.username, "mail.spf_dmarc", dom, "")
    return _back(f"رکوردهای SPF و DMARC برای {dom} در DNS ثبت شد.")


@router.post("/queue/flush")
def flush_queue(request: Request):
    principal = deps.require_admin(request)
    get_sysops().flush_mail_queue()
    auth.audit(principal.id, principal.username, "mail.queue.flush", "", "")
    return _back("صف ایمیل پردازش (Flush) شد.")


@router.post("/catchall/save")
def save_catchall(request: Request, domain: str = Form(...), mode: str = Form("fail"), target_email: str = Form("")):
    principal = deps.require_login(request)
    dom = domain.strip().lower()
    if mode not in ("fail", "ignore", "forward"):
        return _back("حالت Catch-All نامعتبر است.", kind="error")
    if mode == "forward" and not security.is_valid_email(target_email.strip()):
        return _back("آدرس ایمیل مقصد نامعتبر است.", kind="error")
    with database.connect() as conn:
        conn.execute(
            "INSERT INTO mail_catchall (user_id, domain, mode, target_email, updated_at)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(domain) DO UPDATE SET mode=excluded.mode, target_email=excluded.target_email, updated_at=excluded.updated_at",
            (principal.id, dom, mode, target_email.strip().lower(), time.time()),
        )
        conn.commit()
    return _back(f"تنظیمات Catch-All برای {dom} ذخیره شد.")


@router.post("/vacations/create")
def create_vacation(
    request: Request,
    address: str = Form(...),
    subject: str = Form(...),
    body: str = Form(...),
    start_date: str = Form(""),
    end_date: str = Form(""),
):
    principal = deps.require_login(request)
    addr = address.strip().lower()
    if not security.is_valid_email(addr):
        return _back("آدرس ایمیل نامعتبر است.", kind="error")
    with database.connect() as conn:
        conn.execute(
            "INSERT INTO mail_vacations (user_id, address, subject, body, start_date, end_date, created_at)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(address) DO UPDATE SET subject=excluded.subject, body=excluded.body,"
            " start_date=excluded.start_date, end_date=excluded.end_date",
            (principal.id, addr, subject.strip()[:200], body.strip()[:2000], start_date.strip()[:20], end_date.strip()[:20], time.time()),
        )
        conn.commit()
    return _back("پیام تعطیلات ثبت شد.")


@router.post("/vacations/{vid}/delete")
def delete_vacation(request: Request, vid: int):
    principal = deps.require_login(request)
    with database.connect() as conn:
        conn.execute("DELETE FROM mail_vacations WHERE id = ? AND user_id = ?", (vid, principal.id))
        conn.commit()
    return _back("پیام تعطیلات حذف شد.")


@router.post("/spam/create")
def create_spam_filter(
    request: Request,
    filter_type: str = Form(...),
    value: str = Form(...),
    action: str = Form("spambox"),
):
    principal = deps.require_login(request)
    if filter_type not in ("email", "domain", "word", "size_kb") or action not in ("drop", "spambox"):
        return _back("فیلتر اسپم نامعتبر است.", kind="error")
    with database.connect() as conn:
        conn.execute(
            "INSERT INTO mail_spam_filters (user_id, filter_type, value, action, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (principal.id, filter_type, value.strip()[:200], action, time.time()),
        )
        conn.commit()
    return _back("فیلتر اسپم اضافه شد.")


@router.post("/spam/{sid}/delete")
def delete_spam_filter(request: Request, sid: int):
    principal = deps.require_login(request)
    with database.connect() as conn:
        conn.execute("DELETE FROM mail_spam_filters WHERE id = ? AND user_id = ?", (sid, principal.id))
        conn.commit()
    return _back("فیلتر اسپم حذف شد.")


@router.post("/mx/apply")
def apply_mx_template(request: Request, domain: str = Form(...), template: str = Form("local")):
    principal = deps.require_login(request)
    dom = domain.strip().lower()
    owned = [d.domain for d in domain_service.list_domains(user_id=principal.id)]
    if dom not in owned and not principal.is_admin:
        raise HTTPException(status_code=403, detail="Domain not owned")
    templates_map = {
        "local": [(f"mail.{dom}", 10)],
        "google": [("aspmx.l.google.com", 1), ("alt1.aspmx.l.google.com", 5)],
        "microsoft": [(f"{dom.replace('.', '-')}.mail.protection.outlook.com", 0)],
        "zoho": [("mx.zoho.com", 10), ("mx2.zoho.com", 20)],
    }
    mx_list = templates_map.get(template, templates_map["local"])
    now = time.time()
    with database.connect() as conn:
        conn.execute("DELETE FROM dns_records WHERE domain = ? AND type = 'MX'", (dom,))
        for val, prio in mx_list:
            conn.execute(
                "INSERT INTO dns_records (domain, name, type, value, ttl, priority, created_at)"
                " VALUES (?, '@', 'MX', ?, 3600, ?, ?)",
                (dom, val, prio, now),
            )
        conn.commit()
    return _back(f"قالب MX ({template}) برای {dom} اعمال شد.")


@router.post("/dkim/generate")
def generate_dkim(request: Request, domain: str = Form(...)):
    import re
    import shlex
    from .. import config
    principal = deps.require_login(request)
    dom = domain.strip().lower()
    owned = [d.domain for d in domain_service.list_domains(user_id=principal.id)]
    if dom not in owned and not principal.is_admin:
        raise HTTPException(status_code=403, detail="Domain not owned")

    txt_val = "v=DKIM1; k=rsa; p=DEV_MODE_PLACEHOLDER"
    if config.SYSOPS_MODE in ("ssh", "local_sudo"):
        drv = get_sysops()
        key_dir = f"/etc/opendkim/keys/{dom}"
        try:
            drv._exec(
                f"mkdir -p {shlex.quote(key_dir)} && "
                f"(test -f {shlex.quote(key_dir + '/default.txt')} || "
                f"opendkim-genkey -b 2048 -d {shlex.quote(dom)} -D {shlex.quote(key_dir)} -s default) && "
                f"chown -R opendkim:opendkim {shlex.quote(key_dir)}",
                sudo=True,
            )
            _, raw_txt, _ = drv._exec(f"cat {shlex.quote(key_dir + '/default.txt')}", sudo=True)
            chunks = re.findall(r'"([^"]+)"', raw_txt)
            if chunks:
                txt_val = "".join(chunks)
        except Exception as exc:
            return _back(f"DKIM error: {exc}", kind="error")

    now = time.time()
    with database.connect() as conn:
        conn.execute(
            "DELETE FROM dns_records WHERE domain = ? AND name = 'default._domainkey' AND type = 'TXT'",
            (dom,),
        )
        conn.execute(
            "INSERT INTO dns_records (domain, name, type, value, ttl, priority, created_at)"
            " VALUES (?, 'default._domainkey', 'TXT', ?, 3600, 0, ?)",
            (dom, txt_val, now),
        )
        conn.commit()
    auth.audit(principal.id, principal.username, "mail.dkim.generate", dom, "")
    return _back(f"2048-bit DKIM key generated & added to DNS for {dom}.")


@router.get("/webmail")
@router.post("/webmail")
def webmail_page(
    request: Request,
    email_addr: str = Form(""),
    email_pass: str = Form(""),
    action: str = Form(""),
    to_addr: str = Form(""),
    subject: str = Form(""),
    body: str = Form(""),
):
    import email as py_email
    from email.message import EmailMessage
    import imaplib
    import smtplib
    from .. import config

    principal = deps.require_login(request)
    mailboxes = mail_service.list_mailboxes(user_id=principal.id)
    messages: list[dict[str, str]] = []
    status_msg = ""
    status_kind = "ok"

    addr = (email_addr or (mailboxes[0].address if mailboxes else "")).strip().lower()
    if action == "send" and addr and email_pass:
        try:
            msg_obj = EmailMessage()
            msg_obj["From"] = addr
            msg_obj["To"] = to_addr.strip()
            msg_obj["Subject"] = subject.strip() or "(No Subject)"
            msg_obj.set_content(body)
            if config.SYSOPS_MODE in ("ssh", "local_sudo"):
                with smtplib.SMTP("127.0.0.1", 25, timeout=10) as smtp:
                    smtp.send_message(msg_obj)
            status_msg = f"Message sent to {to_addr.strip()}."
            auth.audit(principal.id, principal.username, "webmail.send", f"{addr}->{to_addr}", "")
        except Exception as exc:
            status_msg = f"Send failed: {exc}"
            status_kind = "error"

    if addr and email_pass:
        if config.SYSOPS_MODE in ("ssh", "local_sudo"):
            try:
                with imaplib.IMAP4("127.0.0.1", 143) as imap:
                    imap.login(addr, email_pass)
                    imap.select("INBOX")
                    _, data = imap.search(None, "ALL")
                    ids = (data[0] or b"").split()[-15:]
                    for mid in reversed(ids):
                        _, msg_data = imap.fetch(mid, "(RFC822)")
                        raw = msg_data[0][1] if msg_data and isinstance(msg_data[0], tuple) else b""
                        parsed = py_email.message_from_bytes(raw)
                        snippet = ""
                        if parsed.is_multipart():
                            for part in parsed.walk():
                                if part.get_content_type() == "text/plain":
                                    snippet = (part.get_payload(decode=True) or b"").decode("utf-8", errors="replace")[:300]
                                    break
                        else:
                            snippet = (parsed.get_payload(decode=True) or b"").decode("utf-8", errors="replace")[:300]
                        messages.append({
                            "from": str(parsed.get("From", "")),
                            "subject": str(parsed.get("Subject", "(No Subject)")),
                            "date": str(parsed.get("Date", "")),
                            "snippet": snippet,
                        })
                if not status_msg:
                    status_msg = f"Connected to INBOX ({len(messages)} recent message(s))."
            except Exception as exc:
                status_msg = f"IMAP login failed: {exc}"
                status_kind = "error"
        else:
            messages = [{"from": "welcome@localhost", "subject": "Welcome to NadPanel Webmail", "date": "Today", "snippet": "Sample dev inbox message."}]
            if not status_msg:
                status_msg = "Connected (dev mode)."

    return templates.TemplateResponse(
        request,
        "webmail.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "mail",
            "mailboxes": mailboxes,
            "addr": addr,
            "email_pass": email_pass,
            "messages": messages,
            "msg": status_msg,
            "kind": status_kind,
        },
    )
