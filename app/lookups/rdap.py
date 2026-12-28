"""Domain age from RDAP, the official replacement for WHOIS.

Only the registered domain (never the full address) is sent, and only to the
registry that runs that ending. We ask the registry, not the site.
"""
from __future__ import annotations

import datetime as dt

from . import cache
from .http import call, rdap_servers

DAY = 86400


class LookupFailed(RuntimeError):
    pass


def domain_created(domain: str) -> dt.date | None:
    """Registration date, or None if the registry doesn't publish one.
    Raises LookupFailed if we couldn't find out."""
    key = f"rdap:{domain}"
    if (hit := cache.get(key)) is not None:
        if hit.get("failed"):
            raise LookupFailed(hit["failed"])
        return dt.date.fromisoformat(hit["created"]) if hit.get("created") else None

    server = rdap_servers().get(domain.rsplit(".", 1)[-1])
    if not server:
        raise LookupFailed("no_server")            # this ending has no public RDAP service
    try:
        reply = call("GET", f"{server}domain/{domain}", headers={"Accept": "application/rdap+json"})
        if reply.status_code == 404:
            cache.health("rdap")
            cache.put(key, {"failed": "not_registered"}, DAY // 4)
            raise LookupFailed("not_registered")
        if reply.status_code != 200:
            raise LookupFailed(f"http_{reply.status_code}")
        created = None
        for event in reply.json().get("events", []):
            if event.get("eventAction") == "registration":
                created = event.get("eventDate", "")[:10]
        if created:
            dt.date.fromisoformat(created)
    except LookupFailed as exc:
        if str(exc) != "not_registered":
            cache.health("rdap", str(exc))
            cache.put(key, {"failed": str(exc)}, 300)     # short, so a brief outage doesn't stick
        raise
    except Exception as exc:
        cache.health("rdap", type(exc).__name__)
        cache.put(key, {"failed": "error"}, 300)
        raise LookupFailed(type(exc).__name__) from None
    cache.health("rdap")
    cache.put(key, {"created": created}, 30 * DAY)
    return dt.date.fromisoformat(created) if created else None
