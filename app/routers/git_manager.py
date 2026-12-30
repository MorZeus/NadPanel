"""DirectAdmin-style Git Manager (User Level -> Advanced Features -> Git)."""
from __future__ import annotations

import re
import shlex
from urllib.parse import quote

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .. import auth, config, database, deps
from ..sysops import get_sysops
from ..templating import templates

router = APIRouter(prefix="/git", tags=["git"])

_REPO_URL_RE = re.compile(r"^https://[A-Za-z0-9._:/@~-]+(?:\.git)?$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,64}$")
_SUBDIR_RE = re.compile(r"^[A-Za-z0-9._-]{0,64}$")


def _ensure_table() -> None:
    with database.connect() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS git_repos ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " user_id INTEGER NOT NULL,"
            " domain TEXT NOT NULL,"
            " subdir TEXT NOT NULL DEFAULT '',"
            " repo_url TEXT NOT NULL,"
            " branch TEXT NOT NULL DEFAULT 'main',"
            " last_status TEXT NOT NULL DEFAULT '',"
            " updated_at REAL NOT NULL DEFAULT (strftime('%s','now'))"
            ")"
        )
        conn.commit()


def _user_domains(user_id: int) -> list[str]:
    with database.connect() as conn:
        return [r["domain"] for r in conn.execute("SELECT domain FROM domains WHERE user_id = ? ORDER BY domain", (user_id,)).fetchall()]


def _back(msg: str = "", kind: str = "ok") -> RedirectResponse:
    return RedirectResponse(f"/git?msg={quote(msg)}&kind={kind}", status_code=303)


@router.get("", response_class=HTMLResponse)
def git_page(request: Request, msg: str = "", kind: str = "ok"):
    principal = deps.require_login(request)
    _ensure_table()
    domains = _user_domains(principal.id)
    with database.connect() as conn:
        repos = [dict(r) for r in conn.execute(
            "SELECT * FROM git_repos WHERE user_id = ? ORDER BY id DESC", (principal.id,)
        ).fetchall()]
    return templates.TemplateResponse(
        request,
        "git_manager.html",
        {"app_name": "NadPanel", "principal": principal, "active": "domains",
         "domains": domains, "repos": repos, "msg": msg, "kind": kind},
    )


@router.post("/clone")
def git_clone(
    request: Request,
    domain: str = Form(...),
    subdir: str = Form(""),
    repo_url: str = Form(...),
    branch: str = Form("main"),
):
    principal = deps.require_login(request)
    _ensure_table()
    domain = domain.strip().lower()
    subdir = subdir.strip().strip("/")
    repo_url = repo_url.strip()
    branch = branch.strip() or "main"

    if domain not in _user_domains(principal.id):
        return _back("Access denied: domain not owned by your account.", "error")
    if not _REPO_URL_RE.match(repo_url):
        return _back("Invalid repository URL (use https://...).", "error")
    if not _BRANCH_RE.match(branch):
        return _back("Invalid branch name.", "error")
    if not _SUBDIR_RE.match(subdir):
        return _back("Invalid target subfolder name.", "error")

    status = "cloned (dev)"
    if config.SYSOPS_MODE == "ssh":
        drv = get_sysops()
        target_dir = f"/var/www/{domain}/public_html" + (f"/{subdir}" if subdir else "")
        try:
            drv._exec(
                f"mkdir -p {shlex.quote(target_dir)} && "
                f"(test -d {shlex.quote(target_dir + '/.git')} || "
                f"git clone --depth 1 --branch {shlex.quote(branch)} {shlex.quote(repo_url)} {shlex.quote(target_dir)})",
                sudo=True,
            )
            _, out, _ = drv._exec(f"git -C {shlex.quote(target_dir)} log -1 --oneline", sudo=True, check=False)
            status = out.strip()[:120] or "cloned"
        except Exception as exc:
            return _back(f"Git error: {exc}", "error")

    with database.connect() as conn:
        conn.execute(
            "INSERT INTO git_repos (user_id, domain, subdir, repo_url, branch, last_status) VALUES (?, ?, ?, ?, ?, ?)",
            (principal.id, domain, subdir, repo_url, branch, status),
        )
        conn.commit()
    auth.audit(principal.id, principal.username, "git.clone", f"{domain}/{subdir} <- {repo_url}", "")
    return _back("Repository connected and cloned.", "ok")


@router.post("/{repo_id}/pull")
def git_pull(request: Request, repo_id: int):
    principal = deps.require_login(request)
    _ensure_table()
    with database.connect() as conn:
        r = conn.execute("SELECT * FROM git_repos WHERE id = ? AND user_id = ?", (repo_id, principal.id)).fetchone()
    if not r:
        return _back("Repository not found.", "error")

    status = "pulled (dev)"
    if config.SYSOPS_MODE == "ssh":
        drv = get_sysops()
        target_dir = f"/var/www/{r['domain']}/public_html" + (f"/{r['subdir']}" if r["subdir"] else "")
        try:
            drv._exec(f"git -C {shlex.quote(target_dir)} pull origin {shlex.quote(r['branch'])}", sudo=True)
            _, out, _ = drv._exec(f"git -C {shlex.quote(target_dir)} log -1 --oneline", sudo=True, check=False)
            status = out.strip()[:120] or "updated"
        except Exception as exc:
            return _back(f"Git pull failed: {exc}", "error")

    with database.connect() as conn:
        conn.execute("UPDATE git_repos SET last_status = ?, updated_at = strftime('%s','now') WHERE id = ?", (status, repo_id))
        conn.commit()
    auth.audit(principal.id, principal.username, "git.pull", f"id={repo_id}", "")
    return _back("Repository updated (git pull).", "ok")


@router.post("/{repo_id}/delete")
def git_delete(request: Request, repo_id: int):
    principal = deps.require_login(request)
    _ensure_table()
    with database.connect() as conn:
        conn.execute("DELETE FROM git_repos WHERE id = ? AND user_id = ?", (repo_id, principal.id))
        conn.commit()
    auth.audit(principal.id, principal.username, "git.delete", f"id={repo_id}", "")
    return _back("Repository entry removed.", "ok")
