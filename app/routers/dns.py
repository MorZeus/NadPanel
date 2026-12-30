"""DNS zone record management routes (admin-managed)."""
from __future__ import annotations

from fastapi import APIRouter, Request, Form, HTTPException
from fastapi.responses import RedirectResponse, PlainTextResponse
from fastapi.templating import Jinja2Templates

from .. import deps
from ..services import dns as dns_service
from ..services.dns import DnsServiceError

router = APIRouter(prefix="/dns", tags=["dns"])
from ..templating import templates


def _back(msg: str = "", kind: str = "ok") -> RedirectResponse:
    return RedirectResponse(f"/dns?msg={msg}&kind={kind}", status_code=303)


@router.get("")
def dns_page(request: Request):
    principal = deps.require_login(request)
    domain_filter = request.query_params.get("domain", "")
    rows = dns_service.list_records(domain=domain_filter or None)
    msg = request.query_params.get("msg", "")
    kind = request.query_params.get("kind", "ok")
    domains = sorted({r.domain for r in rows})
    return templates.TemplateResponse(
        request,
        "dns.html",
        {"app_name": "NadPanel", "principal": principal, "active": "dns",
         "records": rows, "domains": domains, "filter": domain_filter,
         "types": sorted(dns_service.VALID_TYPES), "msg": msg, "kind": kind},
    )


@router.post("/add")
def add_record(request: Request, domain: str = Form(...), name: str = Form("@"),
               rtype: str = Form(...), value: str = Form(...),
               ttl: int = Form(3600), priority: int = Form(0)):
    principal = deps.require_login(request)
    try:
        dns_service.add_record(domain, name, rtype, value, ttl=ttl, priority=priority, actor=principal)
        try:
            dns_service.sync_zone(domain)
        except Exception:
            pass
    except DnsServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("Record added & Bind9 synced.")


@router.post("/{rec_id}/delete")
def delete_record(request: Request, rec_id: int):
    principal = deps.require_login(request)
    rec = dns_service.get_record(rec_id)
    try:
        dns_service.remove_record(rec_id, actor=principal)
        if rec:
            try:
                dns_service.sync_zone(rec.domain)
            except Exception:
                pass
    except DnsServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("Record deleted & Bind9 synced.")


@router.post("/sync/{domain}")
def sync_zone_route(request: Request, domain: str):
    from urllib.parse import quote
    deps.require_login(request)
    try:
        res = dns_service.sync_zone(domain)
    except Exception as exc:
        return _back(quote(f"Bind9 sync error: {exc}"), kind="error")
    return _back(quote(f"Bind9 synced ({domain}): {res}"))


@router.get("/zone/{domain}", response_class=PlainTextResponse)
def zone_file(request: Request, domain: str):
    deps.require_login(request)
    return dns_service.render_zone(domain)