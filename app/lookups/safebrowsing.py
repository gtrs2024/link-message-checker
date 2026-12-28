"""Google Safe Browsing v5, hashes.search.

We send only the first 4 bytes of SHA-256 hashes, never the address. Google
answers with full hashes and the comparison happens here.
Docs: developers.google.com/safe-browsing/reference/rest/v5/hashes/search
Terms: free, non-commercial use only.
"""
from __future__ import annotations

import base64
import hashlib
import re
from urllib.parse import unquote_to_bytes

from ..checks.urltools import ParsedURL
from ..config import get_settings
from . import cache
from .http import call

ENDPOINT = "https://safebrowsing.googleapis.com/v5/hashes:search"
THREATS = {"SOCIAL_ENGINEERING", "MALWARE", "UNWANTED_SOFTWARE"}


def _escape(data: bytes) -> str:
    return "".join(f"%{b:02X}" if b <= 32 or b >= 127 or b in b"#%" else chr(b) for b in data)


def _unescape(text: str) -> bytes:
    data = text.encode()
    for _ in range(50):
        new = unquote_to_bytes(data)
        if new == data:
            break
        data = new
    return data


def expressions(url: ParsedURL) -> list[str]:
    """Up to 5 host endings x 6 path beginnings, as Google's documentation says."""
    path = _escape(_unescape(url.path or "/"))
    parts: list[str] = []
    for piece in re.sub(r"/{2,}", "/", path).split("/"):
        if piece == "..":
            if len(parts) > 1:
                parts.pop()
        elif piece != ".":
            parts.append(piece)
    if path.endswith(("/.", "/..")):
        parts.append("")
    path = "/".join(parts) or "/"
    if not path.startswith("/"):
        path = "/" + path

    hosts = [url.host]
    if not url.is_ip:
        labels, base = url.host.split("."), url.registered_domain.count(".") + 1
        for n in range(base, min(base + 4, len(labels))):
            hosts.append(".".join(labels[-n:]))
    paths = [f"{path}?{_escape(_unescape(url.query))}"] if url.query else []
    paths += [path, "/"]
    walk = "/"
    for piece in path.split("/")[1:-1][:3]:
        walk += piece + "/"
        paths.append(walk)
    return list(dict.fromkeys(h + p for h in dict.fromkeys(hosts) for p in dict.fromkeys(paths)))


def _seconds(duration: str) -> int:
    try:
        return max(60, min(86400, int(float(duration.rstrip("s")))))
    except ValueError:
        return 300


def is_listed(url: ParsedURL) -> bool:
    """True on a match. Raises on failure, so a failure never looks like "clear"."""
    full = {hashlib.sha256(e.encode()).digest() for e in expressions(url)}
    missing, matches = [], False
    for prefix in sorted({h[:4] for h in full}):
        hit = cache.get(f"gsb:{prefix.hex()}")
        if hit is None:
            missing.append(prefix)
        else:
            matches |= any(base64.b64decode(x) in full for x in hit)
    if missing:
        try:
            reply = call("GET", ENDPOINT, params=[("key", get_settings().safe_browsing_key), ("alt", "json")]
                         + [("hashPrefixes", base64.b64encode(p).decode()) for p in missing])
            if reply.status_code != 200:
                raise RuntimeError(f"http_{reply.status_code}")
            data = reply.json()
        except Exception as exc:
            cache.health("safe_browsing", str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__)
            raise
        cache.health("safe_browsing")
        by_prefix: dict[bytes, list[str]] = {p: [] for p in missing}
        for item in data.get("fullHashes", []):
            digest = base64.b64decode(item["fullHash"])
            if any(d.get("threatType") in THREATS for d in item.get("fullHashDetails", [])):
                by_prefix.setdefault(digest[:4], []).append(base64.b64encode(digest).decode())
                matches |= digest in full
        keep = _seconds(data.get("cacheDuration", "300s"))
        for prefix, hashes in by_prefix.items():
            cache.put(f"gsb:{prefix.hex()}", hashes, keep)
    return matches
