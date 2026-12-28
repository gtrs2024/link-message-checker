"""The only file in the app that may open a network connection.

Every outside call goes through `call()`, which refuses any host that is not on
a fixed list. A submitted URL is never on that list and redirects are never
followed, so a scan can't reach the site being checked.

(One exception, which has nothing to do with scans: when a user signs in, the
Authlib library talks to Google's sign-in servers itself.)
"""
from __future__ import annotations

import json
import ssl
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

import certifi
import httpx

from ..config import get_settings

MAX_REPLY = 2_000_000
FIXED_HOSTS = {
    "safebrowsing.googleapis.com",       # Google Safe Browsing (hash prefixes only)
    "gmail.googleapis.com",              # Gmail, only for messages the user picks
    "oauth2.googleapis.com",             # Gmail token exchange and disconnect
    "accounts.google.com",
    "phish.co.za",                       # Phishing.Database list download
    "data.phishtank.com",                # PhishTank list download
    "cdn.phishtank.com",
}


class NotAllowed(RuntimeError):
    pass


@lru_cache(maxsize=1)
def rdap_servers() -> dict[str, str]:
    """Top-level domain -> registry server, from IANA's published list, kept in
    the repository so that nobody can add a server at run time."""
    path = Path(__file__).resolve().parents[2] / "data" / "rdap_servers.json"
    return json.loads(path.read_text())


@lru_cache(maxsize=1)
def allowed_hosts() -> frozenset[str]:
    return frozenset(FIXED_HOSTS | {urlsplit(u).hostname for u in rdap_servers().values()})


@lru_cache(maxsize=1)
def _tls() -> ssl.SSLContext:
    return ssl.create_default_context(cafile=certifi.where())


@lru_cache(maxsize=1)
def client() -> httpx.Client:
    # trust_env=False: ignore proxy settings, so requests go where we say.
    return httpx.Client(verify=_tls(), follow_redirects=False, trust_env=False,
                        headers={"User-Agent": "phishing-risk-checker"},
                        limits=httpx.Limits(max_connections=20))


def call(method: str, url: str, *, timeout: float | None = None, max_bytes: int = MAX_REPLY, **kwargs) -> httpx.Response:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in allowed_hosts():
        raise NotAllowed("host is not on the fixed list")
    with client().stream(method, url, timeout=timeout or get_settings().lookup_timeout, **kwargs) as r:
        body = bytearray()
        for chunk in r.iter_bytes():
            body += chunk
            if len(body) > max_bytes:
                raise httpx.HTTPError("reply is too large")
    # Already decompressed, so drop the headers that describe the original bytes.
    headers = [(k, v) for k, v in r.headers.items() if k.lower() not in ("content-encoding", "content-length")]
    return httpx.Response(r.status_code, headers=headers, content=bytes(body), request=r.request)
