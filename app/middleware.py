"""Security middleware: HTTP security headers, CSRF defense, and rate limiting."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from collections import defaultdict
from urllib.parse import urlparse

from fastapi import Request
from fastapi.responses import JSONResponse, PlainTextResponse
from starlette.middleware.base import BaseHTTPMiddleware

from . import config

CSRF_COOKIE = "hp_csrf"
_UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Simple in-memory sliding-window rate limiter for login / API endpoints.
_RATE_BUCKETS: dict[str, list[float]] = defaultdict(list)


def check_rate_limit(key: str, limit: int, window_seconds: int) -> bool:
    """Return True if under limit, False if rate-limited."""
    now = time.time()
    cutoff = now - window_seconds
    bucket = [t for t in _RATE_BUCKETS[key] if t > cutoff]
    if len(bucket) >= limit:
        _RATE_BUCKETS[key] = bucket
        return False
    bucket.append(now)
    _RATE_BUCKETS[key] = bucket
    return True


def make_csrf_token(seed: str = "") -> str:
    """Generate a signed CSRF token."""
    nonce = secrets.token_urlsafe(24)
    msg = f"{seed}:{nonce}".encode("utf-8")
    sig = hmac.new(config.SECRET_KEY.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:24]
    return f"{nonce}.{sig}"


def _same_host(url_value: str, expected_host: str) -> bool:
    if not url_value or not expected_host:
        return True
    try:
        parsed = urlparse(url_value)
        host = (parsed.netloc or "").lower()
        return host == expected_host.lower()
    except ValueError:
        return False


class SecurityMiddleware(BaseHTTPMiddleware):
    """Attach strict security headers and enforce origin/CSRF checks."""

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        method = request.method.upper()

        # 1. Rate-limit failed login & 2FA POSTs by real client IP (10 failed attempts / 5 min).
        fwd = request.headers.get("x-forwarded-for", "")
        client_ip = fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "unknown")
        if method == "POST" and path in ("/login", "/login/2fa"):
            now = time.time()
            cutoff = now - 300
            bucket = [t for t in _RATE_BUCKETS[f"login_fail:{client_ip}"] if t > cutoff]
            _RATE_BUCKETS[f"login_fail:{client_ip}"] = bucket
            if len(bucket) >= 10:
                return PlainTextResponse("Too many failed login attempts. Please wait 5 minutes.", status_code=429)

        # 2. CSRF / Cross-origin protection for state-changing requests.
        if method in _UNSAFE_METHODS:
            auth_header = request.headers.get("authorization", "")
            is_bearer = auth_header.lower().startswith("bearer ")
            if not is_bearer:
                sec_fetch = request.headers.get("sec-fetch-site", "").lower()
                if sec_fetch == "cross-site":
                    return JSONResponse({"detail": "CSRF blocked (cross-site)"}, status_code=403)

                expected_host = request.headers.get("x-forwarded-host") or request.headers.get("host", "")
                origin = request.headers.get("origin", "")
                if origin and not _same_host(origin, expected_host):
                    return JSONResponse({"detail": "CSRF blocked (origin mismatch)"}, status_code=403)

                referer = request.headers.get("referer", "")
                if referer and not _same_host(referer, expected_host):
                    return JSONResponse({"detail": "CSRF blocked (referer mismatch)"}, status_code=403)

                # If X-CSRF-Token header is provided, verify it matches the hp_csrf cookie.
                csrf_header = request.headers.get("x-csrf-token", "")
                csrf_cookie = request.cookies.get(CSRF_COOKIE, "")
                if csrf_header and (not csrf_cookie or not hmac.compare_digest(csrf_header, csrf_cookie)):
                    return JSONResponse({"detail": "CSRF token mismatch"}, status_code=403)

        response = await call_next(request)

        if method == "POST" and path in ("/login", "/login/2fa") and response.status_code == 401:
            _RATE_BUCKETS[f"login_fail:{client_ip}"].append(time.time())

        proto = request.headers.get("x-forwarded-proto", request.url.scheme)
        # 3. Ensure CSRF cookie is issued for browser sessions.
        if CSRF_COOKIE not in request.cookies and not path.startswith("/static"):
            response.set_cookie(
                CSRF_COOKIE,
                make_csrf_token(),
                max_age=config.SESSION_TTL,
                httponly=False,
                samesite="lax",
                secure=(proto == "https"),
                path="/",
            )

        # 4. Strict HTTP Security Headers.
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; form-action 'self'; frame-ancestors 'none'",
        )
        if proto == "https":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        if not path.startswith("/static"):
            response.headers.setdefault("Cache-Control", "no-store")

        return response
