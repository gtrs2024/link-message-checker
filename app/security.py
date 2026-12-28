"""Headers, request limits, signing and encryption."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import ipaddress
import secrets
from urllib.parse import urlsplit

from cryptography.fernet import Fernet, InvalidToken
from fastapi import Request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import text
from sqlalchemy.orm import Session

from .config import get_settings
from .models import now

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; "
       "connect-src 'self'; form-action 'self' https://accounts.google.com; base-uri 'none'; "
       "frame-ancestors 'none'")

HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), interest-cohort=()",
    # Stops link previews of our own pages from resolving anything on them.
    "X-DNS-Prefetch-Control": "off",
}


class TooLarge(Exception):
    pass


class SecurityMiddleware:
    """Adds the headers, limits request size and blocks cross-site form posts."""

    def __init__(self, app, max_body: int):
        self.app, self.max_body = app, max_body

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope["headers"]}
        started = False

        async def send_with_headers(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                extra = dict(HEADERS)
                if get_settings().production:
                    extra["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
                names = {k.lower() for k, _ in message["headers"]}
                if not scope["path"].startswith("/static/") and b"cache-control" not in names:
                    extra["Cache-Control"] = "no-store"
                message["headers"] = list(message["headers"]) + [
                    (k.lower().encode(), v.encode()) for k, v in extra.items() if k.lower().encode() not in names]
            await send(message)

        async def refuse(status: int, words: str):
            await send_with_headers({"type": "http.response.start", "status": status,
                                     "headers": [(b"content-type", b"text/plain; charset=utf-8")]})
            await send({"type": "http.response.body", "body": words.encode()})

        length = headers.get("content-length", "")
        if length and (not length.isdigit() or int(length) > self.max_body):
            return await refuse(413, "That is too large.")
        if scope["method"] not in ("GET", "HEAD", "OPTIONS") and not same_site(headers, scope["path"]):
            return await refuse(403, "This request came from another site.")

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body:
                    raise TooLarge
            return message

        try:
            await self.app(scope, limited_receive, send_with_headers)
        except TooLarge:
            if not started:
                await refuse(413, "That is too large.")


def same_site(headers: dict[str, str], path: str) -> bool:
    """Forms must come from our own pages. API calls use a key instead of a cookie."""
    if path.startswith("/api/"):
        return True
    if headers.get("sec-fetch-site") in ("same-origin", "none"):
        return True
    origin = headers.get("origin")
    if not origin or origin == "null":
        return False
    return urlsplit(origin).netloc == headers.get("host")


# --- signing and encryption ----------------------------------------------------

def _signer(purpose: str) -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(get_settings().secret_key, salt=purpose)


def sign_result(data: dict) -> str:
    return _signer("scan-result").dumps(data)


def read_result(token: str) -> dict | None:
    """The scan result, or None if it was edited or is too old."""
    try:
        return _signer("scan-result").loads(token, max_age=get_settings().report_minutes * 60)
    except (SignatureExpired, BadSignature):
        return None


def _fernet() -> Fernet:
    key = hashlib.sha256(b"field-encryption:" + get_settings().secret_key.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt(value: str) -> str | None:
    try:
        return _fernet().decrypt(value.encode()).decode()
    except InvalidToken:
        return None


def new_api_key() -> tuple[str, str, str]:
    """(full key shown once, prefix, hash). The key is random, so SHA-256 is enough."""
    key = "pc_" + secrets.token_urlsafe(32)
    return key, key[:10], hash_key(key)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


# --- rate limits ---------------------------------------------------------------

def client_ip(request: Request) -> str:
    """The visitor's address. X-Forwarded-For is only believed as far as the
    number of proxies we know about, because visitors can fake the rest."""
    hops, header = get_settings().trusted_proxies, get_settings().client_ip_header
    peer = request.client.host if request.client else "unknown"
    if header and request.headers.get(header):
        peer = request.headers[header].strip()
    elif hops:
        chain = [p.strip() for p in request.headers.get("x-forwarded-for", "").split(",") if p.strip()]
        if len(chain) >= hops:
            peer = chain[-hops]
    try:
        ip = ipaddress.ip_address(peer)
        if ip.version == 6:                       # one home gets a whole /64
            return str(ipaddress.ip_network((ip, 64), strict=False).network_address)
    except ValueError:
        pass
    return peer


def visitor_id(request: Request) -> str:
    """A scrambled address that changes every day, so it can't be traced back later."""
    day = now().date().isoformat()
    raw = f"{day}|{client_ip(request)}".encode()
    return hmac.new(get_settings().secret_key.encode(), raw, hashlib.sha256).hexdigest()[:32]


def hit(db: Session, who: str, name: str, limit: int, seconds: int, cost: int = 1) -> bool:
    """Count one use. False means the limit is reached. The counter lives in the
    database, so it survives restarts and works with several servers."""
    window = int(dt.datetime.now(dt.UTC).timestamp()) // seconds
    count = db.execute(text(
        "INSERT INTO rate_counters (key, count, expires) VALUES (:k, :c, :e) "
        "ON CONFLICT (key) DO UPDATE SET count = rate_counters.count + :c RETURNING count"),
        {"k": f"{name}:{who}:{window}", "c": cost,
         "e": now() + dt.timedelta(seconds=seconds * 2)}).scalar_one()
    db.commit()
    return count <= limit


def allow_scan(db: Session, who: str, cost: int = 1) -> bool:
    s = get_settings()
    # A list counts fully towards the day, but only a fifth towards the minute.
    # Otherwise one list would lock out everyone sharing the same Wi-Fi.
    return (hit(db, who, "scan-min", s.scans_per_minute, 60, max(1, cost // 5))
            and hit(db, who, "scan-day", s.scans_per_day, 86400, cost))
