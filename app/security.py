from __future__ import annotations

import re
import time
from collections import defaultdict
from typing import Any
from urllib.parse import unquote

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

# Offensive scanner User-Agents
_SCANNER_UA_RE = re.compile(
    r"(?:sqlmap|nikto|acunetix|nessus|nuclei|masscan|zgrab|nmap|gobuster|dirbuster|ffuf|wfuzz|wpscan|havij|hydra|burpsuite|owasp\s*zap)",
    re.IGNORECASE,
)

# Common probe paths that do not exist in GarudaWatch
_PROBE_PATH_RE = re.compile(
    r"(?:/\.env|/\.git|/\.htaccess|/wp-admin|/wp-login|/wp-content|/phpmyadmin|/pma|/adminer|/cgi-bin|/etc/passwd|\.\./\.\.|\\\.\\\.|\.php$|\.asp$|\.aspx$|\.bak$|\.sql$)",
    re.IGNORECASE,
)

# SQL Injection patterns
_SQLI_RE = re.compile(
    r"(?:'\s*(?:or|and)\s+[\w'\"]+\s*=\s*[\w'\"]+|\bunion\s+(?:all\s+)?select\b|\bselect\s+.+\s+from\s+\w+|\binsert\s+into\b|\bdrop\s+(?:table|database)\b|\b(?:sleep|benchmark|waitfor\s+delay)\s*\(|/\*!|;\s*(?:drop|delete|update|insert)\b|'\s*--\s*)",
    re.IGNORECASE,
)

# XSS patterns
_XSS_RE = re.compile(
    r"(?:<\s*script\b|</\s*script\s*>|\bon(?:error|load|click|mouseover|focus|mouseenter)\s*=|javascript\s*:|<\s*iframe\b|<\s*svg[^>]*\bon\w+\s*=|document\.(?:cookie|domain|write)|alert\s*\(|prompt\s*\(|confirm\s*\()",
    re.IGNORECASE,
)

# In-memory sliding window for failed logins: ip -> list[timestamp]
_FAILED_LOGINS: dict[str, list[float]] = defaultdict(list)
MAX_FAILED_LOGINS = 5
FAILED_LOGIN_WINDOW_SEC = 300
AUTO_BAN_SECONDS = 1800  # 30 minutes


def get_client_ip(request: Request) -> str:
    # Prefer X-Real-IP set directly by Nginx ($remote_addr) so clients cannot spoof X-Forwarded-For
    x_real = request.headers.get("x-real-ip")
    if x_real:
        return x_real.strip()
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[-1].strip()
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def detect_attack_payload(text: str) -> str | None:
    if not text:
        return None
    decoded = unquote(text)
    for candidate in (text, decoded):
        if _SQLI_RE.search(candidate):
            return "SQL Injection attempt"
        if _XSS_RE.search(candidate):
            return "XSS payload attempt"
    return None


def record_failed_login(store: Any, ip: str, username: str) -> bool:
    """Record a failed login; return True if IP is now auto-banned."""
    now = time.time()
    attempts = [t for t in _FAILED_LOGINS[ip] if now - t < FAILED_LOGIN_WINDOW_SEC]
    attempts.append(now)
    _FAILED_LOGINS[ip] = attempts
    if len(attempts) >= MAX_FAILED_LOGINS:
        store.ban_ip(
            ip=ip,
            reason=f"Brute-force login ({len(attempts)}x gagal pada user '{username[:30]}')",
            duration_seconds=AUTO_BAN_SECONDS,
        )
        _FAILED_LOGINS.pop(ip, None)
        return True
    return False


def clear_failed_logins(ip: str) -> None:
    _FAILED_LOGINS.pop(ip, None)


class SecurityWAFMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, store_getter) -> None:
        super().__init__(app)
        self.store_getter = store_getter

    async def dispatch(self, request: Request, call_next):
        store = self.store_getter()
        ip = get_client_ip(request)
        path = request.url.path or "/"
        ua = request.headers.get("user-agent", "")

        # 1. Check active IP ban
        ban_info = store.get_active_ban(ip)
        if ban_info:
            return JSONResponse(
                status_code=403,
                content={
                    "detail": "Akses diblokir oleh sistem keamanan GarudaWatch.",
                    "reason": ban_info["reason"],
                },
            )

        # 2. Check scanner User-Agent or probe path
        if _SCANNER_UA_RE.search(ua):
            store.ban_ip(
                ip=ip,
                reason=f"Offensive scanner UA terdeteksi ({ua[:60]})",
                duration_seconds=AUTO_BAN_SECONDS * 2,
                path=path,
            )
            return JSONResponse(
                status_code=403,
                content={"detail": "Akses diblokir: aktivitas pemindaian tidak diizinkan."},
            )

        if _PROBE_PATH_RE.search(path):
            store.ban_ip(
                ip=ip,
                reason=f"Path probing terlarang ({path[:80]})",
                duration_seconds=AUTO_BAN_SECONDS,
                path=path,
            )
            return JSONResponse(
                status_code=403,
                content={"detail": "Akses diblokir."},
            )

        # 3. Inspect query string + path for SQLi / XSS
        raw_query = str(request.url.query or "")
        attack = detect_attack_payload(f"{path}?{raw_query}")
        if attack:
            store.ban_ip(ip=ip, reason=f"{attack} pada URL/query", duration_seconds=AUTO_BAN_SECONDS, path=path)
            return JSONResponse(
                status_code=403,
                content={"detail": f"Permintaan diblokir oleh WAF ({attack})."},
            )

        # 4. Inspect request body for JSON/form SQLi/XSS
        if request.method in ("POST", "PUT", "PATCH") and path.startswith("/api/"):
            body_bytes = await request.body()
            if len(body_bytes) <= 512_000:
                body_text = body_bytes.decode("utf-8", errors="ignore")
                body_attack = detect_attack_payload(body_text)
                if body_attack:
                    store.ban_ip(
                        ip=ip,
                        reason=f"{body_attack} pada payload {path}",
                        duration_seconds=AUTO_BAN_SECONDS,
                        path=path,
                    )
                    return JSONResponse(
                        status_code=403,
                        content={"detail": f"Payload diblokir oleh WAF ({body_attack})."},
                    )
            # Re-inject body for downstream FastAPI handlers
            async def receive():
                return {"type": "http.request", "body": body_bytes, "more_body": False}

            request._receive = receive  # noqa: SLF001

        response = await call_next(request)

        # 5. Strict Security Headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.tailwindcss.com; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'"
        )
        return response
