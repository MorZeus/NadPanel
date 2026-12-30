"""Remote Linux FileOps backend over SSH + NOPASSWD sudo.

Every operation executes a small, strictly parameterized Python snippet on the
target host via ``sudo -n python3 -`` with JSON/base64 over stdin, so:
  * filenames with spaces/quotes/unicode are never interpolated into a shell
  * root-owned or www-data-owned webroots (/var/www/<domain>) work seamlessly
  * symlink-escape guards can be checked on the real remote filesystem
"""
from __future__ import annotations

import base64
import json
from typing import Any

from ..sysops import get_sysops
from .base import FileEntry, FileOps

_REMOTE_HELPER = r"""
import base64, json, os, shutil, stat, sys
req = json.loads(sys.stdin.read())
op = req["op"]
p = req.get("path", "")

if op == "list":
    if not os.path.isdir(p):
        print(json.dumps([]))
        sys.exit(0)
    out = []
    for name in os.listdir(p):
        fp = os.path.join(p, name)
        try:
            st = os.lstat(fp)
            is_dir = stat.S_ISDIR(st.st_mode)
            out.append({
                "name": name,
                "path": fp,
                "is_dir": is_dir,
                "size": 0 if is_dir else st.st_size,
                "modified": st.st_mtime,
                "mode": f"{stat.S_IMODE(st.st_mode):04o}",
            })
        except OSError:
            pass
    out.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
    print(json.dumps(out))
elif op == "read":
    with open(p, "rb") as f:
        data = f.read(req.get("limit", 10485760))
    print(base64.b64encode(data).decode("ascii"))
elif op == "write":
    os.makedirs(os.path.dirname(p), exist_ok=True)
    raw = base64.b64decode(req["b64"])
    with open(p, "wb") as f:
        f.write(raw)
    print("OK")
elif op == "delete":
    if os.path.islink(p) or os.path.isfile(p):
        os.unlink(p)
    elif os.path.isdir(p):
        shutil.rmtree(p)
    print("OK")
elif op == "mkdir":
    os.makedirs(p, exist_ok=True)
    print("OK")
elif op == "exists":
    print("1" if os.path.exists(p) else "0")
elif op == "is_dir":
    print("1" if os.path.isdir(p) else "0")
elif op == "rename":
    os.makedirs(os.path.dirname(req["dst"]), exist_ok=True)
    os.rename(p, req["dst"])
    print("OK")
elif op == "copy":
    dst = req["dst"]
    if os.path.isdir(p):
        shutil.copytree(p, dst, dirs_exist_ok=True)
    else:
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(p, dst)
    print("OK")
elif op == "chmod":
    os.chmod(p, int(req["mode"], 8))
    print("OK")
elif op == "realpath":
    print(os.path.realpath(p))
"""


_HELPER_B64 = base64.b64encode(_REMOTE_HELPER.encode("utf-8")).decode("ascii")


class SshFileOps(FileOps):
    def _run(self, payload: dict[str, Any]) -> str:
        from .. import config
        cmd = f"sudo -n python3 -c \"import base64; exec(base64.b64decode('{_HELPER_B64}'))\""
        if config.SYSOPS_MODE == "local_sudo":
            import subprocess
            res = subprocess.run(
                ["sudo", "-n", "python3", "-c", f"import base64; exec(base64.b64decode('{_HELPER_B64}'))"],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                timeout=20.0,
            )
            if res.returncode != 0:
                raise RuntimeError(res.stderr.strip() or f"Local file op failed (rc={res.returncode})")
            return res.stdout.strip()
        drv = get_sysops()
        client = drv._connect()
        stdin, stdout, stderr = client.exec_command(cmd, timeout=20.0)
        stdin.write(json.dumps(payload))
        stdin.channel.shutdown_write()
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        rc = stdout.channel.recv_exit_status()
        if rc != 0:
            raise RuntimeError(err.strip() or f"Remote file op failed (rc={rc})")
        return out.strip()

    def realpath(self, path: str) -> str:
        return self._run({"op": "realpath", "path": path})

    def list_dir(self, path: str) -> list[FileEntry]:
        out = self._run({"op": "list", "path": path})
        rows = json.loads(out or "[]")
        return [
            FileEntry(
                name=r["name"],
                path=r["path"],
                is_dir=bool(r["is_dir"]),
                size=int(r["size"]),
                modified=float(r["modified"]),
                mode=str(r.get("mode", "0644")),
            )
            for r in rows
        ]

    def read_file(self, path: str) -> str:
        return self.read_bytes(path).decode("utf-8", errors="replace")

    def write_file(self, path: str, content: str) -> None:
        self.write_bytes(path, content.encode("utf-8"))

    def write_bytes(self, path: str, data: bytes) -> None:
        b64 = base64.b64encode(data).decode("ascii")
        self._run({"op": "write", "path": path, "b64": b64})

    def read_bytes(self, path: str) -> bytes:
        b64 = self._run({"op": "read", "path": path})
        return base64.b64decode(b64)

    def delete(self, path: str) -> None:
        self._run({"op": "delete", "path": path})

    def mkdir(self, path: str) -> None:
        self._run({"op": "mkdir", "path": path})

    def exists(self, path: str) -> bool:
        return self._run({"op": "exists", "path": path}) == "1"

    def is_dir(self, path: str) -> bool:
        return self._run({"op": "is_dir", "path": path}) == "1"

    def rename(self, src: str, dst: str) -> None:
        self._run({"op": "rename", "path": src, "dst": dst})

    def copy(self, src: str, dst: str) -> None:
        self._run({"op": "copy", "path": src, "dst": dst})

    def chmod(self, path: str, mode_octal: str) -> None:
        self._run({"op": "chmod", "path": path, "mode": mode_octal})
