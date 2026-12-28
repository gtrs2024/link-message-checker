"""Remember lookup answers for a while, and count how each service is doing."""
from __future__ import annotations

import datetime as dt
import json

from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from ..db import session
from ..models import LookupCache, LookupHealth, now


def get(key: str):
    with session() as db:
        row = db.get(LookupCache, key[:300])
        return json.loads(row.value) if row and row.expires > now() else None


def put(key: str, value, seconds: int) -> None:
    try:
        with session() as db:
            db.merge(LookupCache(key=key[:300], value=json.dumps(value), expires=now() + dt.timedelta(seconds=seconds)))
    except IntegrityError:
        pass            # another check saved an answer for the same domain a moment earlier


def health(service: str, error: str = "") -> None:
    """Record success, or the type of failure. Never the address being checked."""
    column, other = ("failed", "ok") if error else ("ok", "failed")
    with session() as db:
        db.execute(text(
            f"INSERT INTO lookup_health (service, {column}, {other}, last_{column}, last_error) "
            f"VALUES (:s, 1, 0, :t, :e) ON CONFLICT (service) DO UPDATE SET "
            f"{column} = lookup_health.{column} + 1, last_{column} = :t"
            + (", last_error = :e" if error else "")), {"s": service, "t": now(), "e": error[:80]})


def all_health() -> list[LookupHealth]:
    with session() as db:
        return db.query(LookupHealth).order_by(LookupHealth.service).all()
