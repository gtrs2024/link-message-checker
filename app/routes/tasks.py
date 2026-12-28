"""The daily job: fresh blocklists, and deleting what has passed its time limit.

A server that is always on does both by itself. Vercel only runs the site while
someone is using it, so it calls this address once a day (see vercel.json).
"""
from __future__ import annotations

import datetime as dt
import hmac

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import delete

from ..config import get_settings
from ..db import session
from ..lookups import blocklists
from ..models import GmailToken, LookupCache, RateCounter, WrongResult, now
from ..web import Problem

router = APIRouter()


def clean_up() -> None:
    """Delete what has passed its time limit."""
    with session() as db:
        for table in (LookupCache, RateCounter, GmailToken):
            db.execute(delete(table).where(table.expires < now()))
        db.execute(delete(WrongResult).where(WrongResult.created < now() - dt.timedelta(days=get_settings().report_keep_days)))


@router.get("/tasks/daily")
def daily(request: Request):
    secret, sent = get_settings().cron_secret, request.headers.get("authorization", "")
    if len(secret) < 16 or not hmac.compare_digest(sent.encode(), f"Bearer {secret}".encode()):
        raise Problem("not_found", 404)
    clean_up()
    done = {}
    for name in blocklists.enabled():
        try:
            blocklists.update(name)
            done[name] = "updated"
        except Exception:                        # the reason is in lookup health, on the Admin page
            done[name] = "failed"
    return JSONResponse(done, 200 if done["phishing_database"] == "updated" else 500)
