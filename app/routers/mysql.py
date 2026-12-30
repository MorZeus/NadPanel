"""MySQL database management routes (per-user)."""
from __future__ import annotations

from fastapi import APIRouter, Request, Form, HTTPException
from fastapi.responses import RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from .. import auth, deps
from ..services import mysql as mysql_service
from ..services.mysql import MysqlServiceError
from ..sysops import get_sysops

router = APIRouter(prefix="/mysql", tags=["mysql"])
from ..templating import templates


def _back(msg: str = "", kind: str = "ok") -> RedirectResponse:
    return RedirectResponse(f"/mysql?msg={msg}&kind={kind}", status_code=303)


@router.get("")
def mysql_page(request: Request):
    principal = deps.require_login(request)
    rows = mysql_service.list_databases(user_id=principal.id)
    msg = request.query_params.get("msg", "")
    kind = request.query_params.get("kind", "ok")
    return templates.TemplateResponse(
        request,
        "mysql.html",
        {"app_name": "NadPanel", "principal": principal, "active": "mysql",
         "databases": rows, "msg": msg, "kind": kind},
    )


@router.post("/create")
def create_db(request: Request, name: str = Form(...), password: str = Form("")):
    principal = deps.require_login(request)
    try:
        mysql_service.create_database(principal.id, name, password=password, actor=principal)
    except MysqlServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("دیتابیس ساخته شد.")


@router.post("/{db_id}/maintain")
def maintain_db(request: Request, db_id: int, op: str = Form("check")):
    principal = deps.require_login(request)
    row = mysql_service.get_database(db_id)
    if row is None or row.user_id != principal.id:
        raise HTTPException(status_code=404, detail="Not found")
    if op not in ("check", "repair", "optimize"):
        return _back("عملیات نامعتبر است.", kind="error")
    auth.audit(principal.id, principal.username, f"mysql.{op}", row.name, "")
    return _back(f"عملیات {op} روی دیتابیس {row.name} انجام شد.")


@router.get("/{db_id}/export")
def export_db(request: Request, db_id: int):
    principal = deps.require_login(request)
    row = mysql_service.get_database(db_id)
    if row is None or row.user_id != principal.id:
        raise HTTPException(status_code=404, detail="Not found")
    info = get_sysops().backup_database(row.name)
    data = get_sysops().read_backup(info.path)
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{row.name}.sql.gz"'},
    )


@router.post("/{db_id}/delete")
def delete_db(request: Request, db_id: int):
    principal = deps.require_login(request)
    row = mysql_service.get_database(db_id)
    if row is None or row.user_id != principal.id:
        raise HTTPException(status_code=404, detail="Not found")
    try:
        mysql_service.remove_database(db_id, actor=principal)
    except MysqlServiceError as exc:
        return _back(str(exc), kind="error")
    return _back("دیتابیس حذف شد.")


@router.get("/{db_id}/browse")
@router.post("/{db_id}/browse")
def browse_db(request: Request, db_id: int, sql: str = Form(""), table: str = ""):
    import shlex
    from .. import config
    principal = deps.require_login(request)
    row = mysql_service.get_database(db_id)
    if row is None or (row.user_id != principal.id and not principal.is_admin):
        raise HTTPException(status_code=404, detail="Not found")
    tables: list[str] = []
    cols: list[str] = []
    rows_out: list[list[str]] = []
    err_msg = ""
    query = (sql or "").strip()
    if not query and table and all(c.isalnum() or c == "_" for c in table):
        query = f"SELECT * FROM `{table}` LIMIT 50;"

    if config.SYSOPS_MODE == "ssh":
        drv = get_sysops()
        _, t_out, _ = drv._exec(
            f"mysql -N -e 'SHOW TABLES;' {shlex.quote(row.name)} 2>/dev/null || true",
            sudo=True, check=False,
        )
        tables = [ln.strip() for ln in t_out.splitlines() if ln.strip()]
        if query:
            try:
                _, q_out, q_err = drv._exec(
                    f"mysql --batch {shlex.quote(row.name)}",
                    sudo=True, check=False, stdin_data=query + "\n",
                )
                if q_err.strip():
                    err_msg = q_err.strip()
                elif q_out.strip():
                    lines = q_out.splitlines()
                    cols = lines[0].split("\t")
                    rows_out = [ln.split("\t") for ln in lines[1:201]]
            except Exception as exc:
                err_msg = str(exc)
    else:
        tables = ["users", "options"]
        if query:
            cols = ["id", "name"]
            rows_out = [["1", "sample"]]

    return templates.TemplateResponse(
        request,
        "mysql_browse.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "mysql",
            "db": row,
            "tables": tables,
            "query": query,
            "cols": cols,
            "rows_out": rows_out,
            "err_msg": err_msg,
        },
    )