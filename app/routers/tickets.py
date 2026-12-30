"""Support Tickets & Internal Message System (Admin / Reseller / User)."""
from __future__ import annotations

import time
from urllib.parse import quote

from fastapi import APIRouter, Request, Form, HTTPException
from fastapi.responses import RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import auth, database, deps

router = APIRouter(prefix="/tickets", tags=["tickets"])
from ..templating import templates


def _can_access_ticket(principal: auth.Principal, ticket_row) -> bool:
    if principal.is_admin:
        return True
    if ticket_row["user_id"] == principal.id:
        return True
    if principal.is_reseller and ticket_row["parent_id"] == principal.id:
        return True
    return False


@router.get("")
def tickets_page(request: Request, msg: str = "", kind: str = "ok"):
    principal = deps.require_login(request)
    with database.connect() as conn:
        if principal.is_admin:
            rows = conn.execute(
                "SELECT t.*, u.username FROM tickets t JOIN users u ON u.id = t.user_id ORDER BY t.updated_at DESC"
            ).fetchall()
        elif principal.is_reseller:
            rows = conn.execute(
                "SELECT t.*, u.username FROM tickets t JOIN users u ON u.id = t.user_id"
                " WHERE t.user_id = ? OR u.parent_id = ? ORDER BY t.updated_at DESC",
                (principal.id, principal.id),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT t.*, u.username FROM tickets t JOIN users u ON u.id = t.user_id"
                " WHERE t.user_id = ? ORDER BY t.updated_at DESC",
                (principal.id,),
            ).fetchall()
    return templates.TemplateResponse(
        request,
        "tickets.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "tickets",
            "tickets": [dict(r) for r in rows],
            "selected": None,
            "messages": [],
            "msg": msg,
            "kind": kind,
        },
    )


@router.post("/create")
def create_ticket(request: Request, subject: str = Form(...), priority: str = Form("normal"), body: str = Form(...)):
    principal = deps.require_login(request)
    subj = subject.strip()[:120]
    msg_body = body.strip()[:4000]
    if not subj or not msg_body:
        return RedirectResponse("/tickets?msg=" + quote("موضوع و متن پیام الزامی است") + "&kind=error", status_code=303)
    if priority not in ("low", "normal", "high"):
        priority = "normal"
    now = time.time()
    with database.connect() as conn:
        cur = conn.execute(
            "INSERT INTO tickets (user_id, subject, status, priority, created_at, updated_at)"
            " VALUES (?, ?, 'open', ?, ?, ?)",
            (principal.id, subj, priority, now, now),
        )
        tid = int(cur.lastrowid)
        conn.execute(
            "INSERT INTO ticket_messages (ticket_id, sender_id, body, created_at) VALUES (?, ?, ?, ?)",
            (tid, principal.id, msg_body, now),
        )
        conn.commit()
    auth.audit(principal.id, principal.username, "ticket.create", f"id={tid}", request.client.host if request.client else "")
    return RedirectResponse(f"/tickets/{tid}?msg=" + quote("تیکت ثبت شد"), status_code=303)


@router.get("/{ticket_id}")
def view_ticket(request: Request, ticket_id: int, msg: str = "", kind: str = "ok"):
    principal = deps.require_login(request)
    with database.connect() as conn:
        t = conn.execute(
            "SELECT t.*, u.username, u.parent_id FROM tickets t JOIN users u ON u.id = t.user_id WHERE t.id = ?",
            (ticket_id,),
        ).fetchone()
        if t is None or not _can_access_ticket(principal, t):
            raise HTTPException(status_code=404, detail="Ticket not found")
        msgs = conn.execute(
            "SELECT m.*, u.username, u.role FROM ticket_messages m JOIN users u ON u.id = m.sender_id"
            " WHERE m.ticket_id = ? ORDER BY m.id ASC",
            (ticket_id,),
        ).fetchall()
    return templates.TemplateResponse(
        request,
        "tickets.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "tickets",
            "tickets": [],
            "selected": dict(t),
            "messages": [dict(m) for m in msgs],
            "msg": msg,
            "kind": kind,
        },
    )


@router.post("/{ticket_id}/reply")
def reply_ticket(request: Request, ticket_id: int, body: str = Form(...)):
    principal = deps.require_login(request)
    msg_body = body.strip()[:4000]
    if not msg_body:
        return RedirectResponse(f"/tickets/{ticket_id}?msg=" + quote("متن پاسخ خالی است") + "&kind=error", status_code=303)
    now = time.time()
    with database.connect() as conn:
        t = conn.execute(
            "SELECT t.*, u.parent_id FROM tickets t JOIN users u ON u.id = t.user_id WHERE t.id = ?",
            (ticket_id,),
        ).fetchone()
        if t is None or not _can_access_ticket(principal, t):
            raise HTTPException(status_code=404, detail="Ticket not found")
        new_status = "answered" if (principal.is_admin or principal.is_reseller) and t["user_id"] != principal.id else "open"
        conn.execute(
            "INSERT INTO ticket_messages (ticket_id, sender_id, body, created_at) VALUES (?, ?, ?, ?)",
            (ticket_id, principal.id, msg_body, now),
        )
        conn.execute("UPDATE tickets SET status = ?, updated_at = ? WHERE id = ?", (new_status, now, ticket_id))
        conn.commit()
    return RedirectResponse(f"/tickets/{ticket_id}?msg=" + quote("پاسخ ثبت شد"), status_code=303)


@router.post("/{ticket_id}/close")
def close_ticket(request: Request, ticket_id: int):
    principal = deps.require_login(request)
    with database.connect() as conn:
        t = conn.execute(
            "SELECT t.*, u.parent_id FROM tickets t JOIN users u ON u.id = t.user_id WHERE t.id = ?",
            (ticket_id,),
        ).fetchone()
        if t is None or not _can_access_ticket(principal, t):
            raise HTTPException(status_code=404, detail="Ticket not found")
        conn.execute("UPDATE tickets SET status = 'closed', updated_at = ? WHERE id = ?", (time.time(), ticket_id))
        conn.commit()
    return RedirectResponse(f"/tickets/{ticket_id}?msg=" + quote("تیکت بسته شد"), status_code=303)
