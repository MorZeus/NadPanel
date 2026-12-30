"""End-to-end test for the file manager, including path-traversal security."""
from __future__ import annotations

import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar

BASE = "http://127.0.0.1:8000"
BOUNDARY = "----HostPanelTestBoundary1234567890"


def _opener():
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))


def _get(opener, path):
    try:
        with opener.open(BASE + path, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _post(opener, path, fields):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(BASE + path, data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def _post_multipart(opener, path, fields, file_field, file_name, file_bytes):
    """Build a multipart/form-data body manually (stdlib only)."""
    parts = []
    for k, v in fields.items():
        parts.append(f"--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
    parts.append(
        f"--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{file_field}\"; filename=\"{file_name}\"\r\n"
        f"Content-Type: application/octet-stream\r\n\r\n".encode()
        + file_bytes
        + b"\r\n"
    )
    parts.append(f"--{BOUNDARY}--\r\n".encode())
    body = b"".join(parts)
    req = urllib.request.Request(BASE + path, data=body, method="POST")
    req.add_header("Content-Type", f"multipart/form-data; boundary={BOUNDARY}")
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def main() -> int:
    for _ in range(30):
        try:
            _get(_opener(), "/login")
            break
        except Exception:
            time.sleep(0.5)
    else:
        print("FAIL: server unreachable")
        return 1

    results = []
    op = _opener()
    _post(op, "/login", {"username": "admin", "password": "TestPass123!"})

    # 1) Browse root (empty home).
    status, body = _get(op, "/files")
    results.append(("GET /files -> 200", status == 200 and "فایل‌منیجر" in body.decode(errors="replace")))

    # 2) Create a directory.
    _post(op, "/files/mkdir", {"dir": "", "new_dir": "subdir"})
    status, body = _get(op, "/files")
    txt = body.decode(errors="replace")
    results.append(("mkdir subdir", "subdir" in txt))

    # 3) Upload a text file into root.
    status, raw = _post_multipart(op, "/files/upload", {"dir": ""}, "file", "hello.txt", b"Hello, HostPanel!")
    status, body = _get(op, "/files")
    results.append(("upload hello.txt", "hello.txt" in body.decode(errors="replace")))

    # 4) Read/edit the text file.
    status, body = _get(op, "/files/edit?path=hello.txt")
    results.append(("edit text file", status == 200 and "Hello, HostPanel!" in body.decode(errors="replace")))

    # 5) Save (overwrite) the file.
    _post(op, "/files/save", {"path": "hello.txt", "content": "Updated content 123"})
    status, body = _get(op, "/files/edit?path=hello.txt")
    results.append(("save file", "Updated content 123" in body.decode(errors="replace")))

    # 6) Upload a BINARY file and verify it round-trips byte-exact via download.
    bin_data = bytes(range(256))  # all byte values, incl. null & high bytes
    _post_multipart(op, "/files/upload", {"dir": "subdir"}, "file", "blob.bin", bin_data)
    status, raw = _get(op, f"/files/download?path=subdir/blob.bin")
    results.append(("binary upload+download exact", status == 200 and raw == bin_data))

    # 7) Rename a file.
    _post(op, "/files/rename", {"src": "hello.txt", "dst": "renamed.txt", "dir": ""})
    status, body = _get(op, "/files")
    txt = body.decode(errors="replace")
    results.append(("rename file", "renamed.txt" in txt and "hello.txt" not in txt.replace("renamed.txt", "")))

    # --- SECURITY: path traversal must be blocked ---
    # 8) Traversal via edit path -> must NOT leak /etc/passwd or escape home.
    status, body = _get(op, "/files/edit?path=../../../etc/passwd")
    leaked = status == 200 and b"root:" in body
    results.append(("traversal edit blocked", status in (400, 404) or not leaked))

    # 9) Traversal via download -> blocked.
    status, raw = _get(op, "/files/download?path=../../../etc/passwd")
    results.append(("traversal download blocked", status in (400, 404) or b"root:" not in raw))

    # 10) Absolute path traversal -> blocked.
    status, body = _get(op, "/files/edit?path=/etc/passwd")
    results.append(("absolute path blocked", status in (400, 404)))

    # 11) Delete the file and confirm gone.
    _post(op, "/files/delete", {"path": "renamed.txt", "dir": ""})
    status, body = _get(op, "/files")
    results.append(("delete file", "renamed.txt" not in body.decode(errors="replace")))

    ok = all(p for _, p in results)
    for name, passed in results:
        print(("PASS  " if passed else "FAIL  ") + name)
    print("ALL OK" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())