"""File manager routes (per-user, path-confined to home and owned domains)."""
from __future__ import annotations

import datetime
import io
import mimetypes
import zipfile
from typing import List
from urllib.parse import quote

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .. import auth, deps
from ..services import files as file_service
from ..services.files import FileServiceError
from ..templating import templates

router = APIRouter(prefix="/files", tags=["files"])


def _back(msg: str = "", kind: str = "ok", dir_: str = "") -> RedirectResponse:
    return RedirectResponse(f"/files?dir={quote(dir_)}&msg={quote(msg)}&kind={kind}", status_code=303)


def _human_size(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.2f} MB"


def _fmt_time(ts: float) -> str:
    if not ts:
        return "—"
    return datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")


def _zip_add_recursive(zf: zipfile.ZipFile, username: str, rel_path: str, arc_prefix: str) -> None:
    resolved = file_service.resolve(username, rel_path)
    fo = file_service.get_fileops()
    if fo.is_dir(resolved):
        for child in fo.list_dir(resolved):
            child_rel = f"{rel_path}/{child.name}"
            child_arc = f"{arc_prefix}/{child.name}"
            _zip_add_recursive(zf, username, child_rel, child_arc)
    else:
        zf.writestr(arc_prefix, fo.read_bytes(resolved))


@router.get("")
def browse(request: Request, dir: str = "", q: str = "", msg: str = "", kind: str = "ok"):
    principal = deps.require_login(request)
    try:
        entries = file_service.list_dir(principal.username, dir)
    except FileServiceError as exc:
        return _back(str(exc), "error", "")
    if q.strip():
        needle = q.strip().lower()
        entries = [e for e in entries if needle in e.name.lower()]
    crumbs = [s for s in dir.split("/") if s] if dir else []
    return templates.TemplateResponse(
        request,
        "files.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "files",
            "entries": entries,
            "dir": dir,
            "q": q,
            "crumbs": crumbs,
            "msg": msg,
            "kind": kind,
            "is_text": file_service.is_text,
            "is_image": file_service.is_image,
            "human_size": _human_size,
            "fmt_time": _fmt_time,
        },
    )


@router.post("/newfile")
def new_file(request: Request, dir: str = Form(""), filename: str = Form(...)):
    principal = deps.require_login(request)
    name = filename.strip().lstrip("/")
    if not name or "/" in name or "\\" in name:
        return _back("Invalid file name.", "error", dir)
    rel = f"{dir.rstrip('/')}/{name}".lstrip("/")
    try:
        file_service.write_text(principal.username, rel, "")
        auth.audit(principal.id, principal.username, "file.create", rel, "")
    except FileServiceError as exc:
        return _back(str(exc), "error", dir)
    if file_service.is_text(rel):
        return RedirectResponse(f"/files/edit?path={quote(rel)}", status_code=303)
    return _back("File created.", "ok", dir)


@router.post("/mkdir")
def mkdir(request: Request, dir: str = Form(""), new_dir: str = Form(...)):
    principal = deps.require_login(request)
    try:
        rel = f"{dir.rstrip('/')}/{new_dir.strip()}".lstrip("/")
        file_service.mkdir(principal.username, rel)
        auth.audit(principal.id, principal.username, "file.mkdir", rel, "")
    except FileServiceError as exc:
        return _back(str(exc), "error", dir)
    return _back("Folder created.", "ok", dir)


@router.post("/delete")
def delete(request: Request, path: str = Form(...), dir: str = Form("")):
    principal = deps.require_login(request)
    try:
        file_service.delete(principal.username, path)
        auth.audit(principal.id, principal.username, "file.delete", path, "")
    except FileServiceError as exc:
        return _back(str(exc), "error", dir)
    return _back("Deleted.", "ok", dir)


@router.post("/bulk")
def bulk_action(request: Request, action: str = Form(...), paths: List[str] = Form(default=[]), dir: str = Form("")):
    principal = deps.require_login(request)
    if not paths:
        return _back("No items selected.", "error", dir)
    try:
        if action == "delete":
            for p in paths:
                file_service.delete(principal.username, p)
            auth.audit(principal.id, principal.username, "file.bulk_delete", f"count={len(paths)}", "")
            return _back(f"Deleted {len(paths)} item(s).", "ok", dir)
        if action == "zip":
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for p in paths:
                    _zip_add_recursive(zf, principal.username, p, p.rsplit("/", 1)[-1])
            zip_rel = f"{dir.rstrip('/')}/archive.zip".lstrip("/")
            file_service.write_binary(principal.username, zip_rel, buf.getvalue())
            auth.audit(principal.id, principal.username, "file.bulk_zip", zip_rel, "")
            return _back("Created archive.zip.", "ok", dir)
    except Exception as exc:
        return _back(str(exc), "error", dir)
    return _back("Unknown bulk action.", "error", dir)


@router.post("/rename")
def rename(request: Request, src: str = Form(...), dst: str = Form(...), dir: str = Form("")):
    principal = deps.require_login(request)
    try:
        dst_clean = dst.strip()
        if "/" not in dst_clean and dir:
            dst_clean = f"{dir.rstrip('/')}/{dst_clean}"
        file_service.rename(principal.username, src, dst_clean)
        auth.audit(principal.id, principal.username, "file.rename", f"{src}->{dst_clean}", "")
    except FileServiceError as exc:
        return _back(str(exc), "error", dir)
    return _back("Renamed.", "ok", dir)


@router.post("/copy")
def copy_item(request: Request, src: str = Form(...), dst: str = Form(...), dir: str = Form("")):
    principal = deps.require_login(request)
    try:
        dst_clean = dst.strip()
        if "/" not in dst_clean and dir:
            dst_clean = f"{dir.rstrip('/')}/{dst_clean}"
        file_service.copy(principal.username, src, dst_clean)
        auth.audit(principal.id, principal.username, "file.copy", f"{src}->{dst_clean}", "")
    except FileServiceError as exc:
        return _back(str(exc), "error", dir)
    return _back("Copied.", "ok", dir)


@router.post("/chmod")
def chmod_item(request: Request, path: str = Form(...), mode: str = Form(...), dir: str = Form("")):
    principal = deps.require_login(request)
    try:
        file_service.chmod(principal.username, path, mode)
        auth.audit(principal.id, principal.username, "file.chmod", f"{path}={mode}", "")
    except FileServiceError as exc:
        return _back(str(exc), "error", dir)
    return _back(f"Permissions updated ({mode}).", "ok", dir)


@router.post("/upload")
async def upload(
    request: Request,
    dir: str = Form(""),
    files: List[UploadFile] = File(default=[]),
    file: UploadFile | None = File(default=None),
):
    principal = deps.require_login(request)
    items = list(files)
    if file is not None and file.filename:
        items.append(file)
    if not items:
        return _back("No file selected.", "error", dir)
    try:
        count = 0
        for item in items:
            if not item.filename:
                continue
            data = await item.read()
            rel = f"{dir.rstrip('/')}/{item.filename}".lstrip("/")
            file_service.write_binary(principal.username, rel, data)
            count += 1
        auth.audit(principal.id, principal.username, "file.upload", f"dir={dir} count={count}", "")
    except FileServiceError as exc:
        return _back(str(exc), "error", dir)
    return _back(f"Uploaded {count} file(s).", "ok", dir)


@router.post("/compress")
def compress_file(request: Request, path: str = Form(...), dir: str = Form("")):
    principal = deps.require_login(request)
    try:
        buf = io.BytesIO()
        arc_name = path.rsplit("/", 1)[-1]
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            _zip_add_recursive(zf, principal.username, path, arc_name)
        zip_rel = f"{path}.zip"
        file_service.write_binary(principal.username, zip_rel, buf.getvalue())
        auth.audit(principal.id, principal.username, "file.zip", zip_rel, "")
    except Exception as exc:
        return _back(str(exc), "error", dir)
    return _back("Archive (.zip) created.", "ok", dir)


@router.post("/extract")
def extract_zip(request: Request, path: str = Form(...), dir: str = Form("")):
    principal = deps.require_login(request)
    try:
        raw = file_service.read_binary(principal.username, path)
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            for member in zf.infolist():
                if member.is_dir():
                    continue
                clean_name = member.filename.replace("\\", "/").lstrip("/")
                if ".." in clean_name.split("/") or not clean_name:
                    raise FileServiceError("Invalid path inside zip archive.")
                target_rel = f"{dir.rstrip('/')}/{clean_name}".lstrip("/")
                file_service.write_binary(principal.username, target_rel, zf.read(member.filename))
        auth.audit(principal.id, principal.username, "file.extract", path, "")
    except Exception as exc:
        return _back(str(exc), "error", dir)
    return _back("Archive extracted.", "ok", dir)


@router.get("/download")
def download(request: Request, path: str = ""):
    principal = deps.require_login(request)
    try:
        data = file_service.read_binary(principal.username, path)
    except FileServiceError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    name = path.rsplit("/", 1)[-1] or "download"
    return Response(
        content=data,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(name)}"},
    )


@router.get("/raw")
def raw_preview(request: Request, path: str = ""):
    principal = deps.require_login(request)
    if not file_service.is_image(path):
        raise HTTPException(status_code=400, detail="Only image preview is supported.")
    try:
        data = file_service.read_binary(principal.username, path)
    except FileServiceError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    mime, _ = mimetypes.guess_type(path)
    return Response(content=data, media_type=mime or "application/octet-stream")


@router.get("/edit", response_class=HTMLResponse)
def edit_page(request: Request, path: str = "", msg: str = "", kind: str = "ok"):
    principal = deps.require_login(request)
    try:
        content = file_service.read_text(principal.username, path)
    except FileServiceError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    parent_dir = path.rsplit("/", 1)[0] if "/" in path else ""
    ext = ("." + path.rsplit(".", 1)[-1].lower()) if "." in path else "text"
    return templates.TemplateResponse(
        request,
        "file_edit.html",
        {
            "app_name": "NadPanel",
            "principal": principal,
            "active": "files",
            "path": path,
            "parent_dir": parent_dir,
            "ext": ext,
            "content": content,
            "msg": msg,
            "kind": kind,
        },
    )


@router.post("/save")
def save(request: Request, path: str = Form(...), content: str = Form(""), stay: str = Form("1")):
    principal = deps.require_login(request)
    try:
        file_service.write_text(principal.username, path, content)
        auth.audit(principal.id, principal.username, "file.save", path, "")
    except FileServiceError as exc:
        return _back(str(exc), "error")
    if stay == "0":
        parent_dir = path.rsplit("/", 1)[0] if "/" in path else ""
        return _back("File saved.", "ok", parent_dir)
    return RedirectResponse(f"/files/edit?path={quote(path)}&msg={quote('File saved.')}&kind=ok", status_code=303)
