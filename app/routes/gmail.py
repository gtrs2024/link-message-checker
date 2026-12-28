"""Read-only Gmail connection. Off until GMAIL_ENABLED=true, which should wait
for Google's approval (see README.md).

The user picks messages. We read only those, scan them in memory and forget
them. The access token is encrypted, lasts about an hour, and we never ask for
one that lasts longer.
"""
from __future__ import annotations

import base64
import datetime as dt
import re

from authlib.integrations.starlette_client import OAuth, OAuthError
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from .. import scan
from ..config import get_settings
from ..db import get_db
from ..lookups.http import call
from ..models import GmailToken, User, now
from ..security import decrypt, encrypt
from ..web import Problem, check_form, need_user, page
from .account import GOOGLE
from .pages import guard, show

router = APIRouter()
API = "https://gmail.googleapis.com/gmail/v1/users/me/messages"
SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
MAX_PICKED = 5
OPTIONS = {"scope": SCOPE, "code_challenge_method": "S256"}


def ready() -> None:
    if not get_settings().gmail_ready:
        raise Problem("not_found", 404)


def oauth() -> OAuth:
    s, client = get_settings(), OAuth()
    client.register("gmail", client_id=s.google_client_id, client_secret=s.google_client_secret,
                    server_metadata_url=GOOGLE, client_kwargs=dict(OPTIONS))
    return client


def token_for(db: Session, user: User) -> str | None:
    row = db.get(GmailToken, user.id)
    return decrypt(row.token) if row and row.expires > now() else None


def ask(token: str, url: str, params=None) -> dict:
    try:
        reply = call("GET", url, params=params, headers={"Authorization": f"Bearer {token}"}, max_bytes=8_000_000)
    except Exception:
        raise Problem("offline", 502) from None
    if reply.status_code != 200:
        raise Problem("offline", 502)
    return reply.json()


@router.get("/gmail/connect")
async def connect(request: Request, db: Session = Depends(get_db)):
    ready()
    user = need_user(request, db)
    # access_type=online: no refresh token, so access ends by itself.
    return await oauth().gmail.authorize_redirect(request, get_settings().public_url.rstrip("/") + "/gmail/done",
                                                  access_type="online", login_hint=user.email)


@router.get("/gmail/done")
async def done(request: Request, db: Session = Depends(get_db)):
    ready()
    user = need_user(request, db)
    try:
        token = await oauth().gmail.authorize_access_token(request)
    except OAuthError:
        return RedirectResponse("/account", 303)
    if SCOPE not in token.get("scope", "").split():
        return RedirectResponse("/account", 303)
    db.merge(GmailToken(user_id=user.id, token=encrypt(token["access_token"]),
                        expires=now() + dt.timedelta(seconds=min(3600, int(token.get("expires_in", 3600))) - 60)))
    db.commit()
    return RedirectResponse("/gmail", 303)


@router.get("/gmail", response_class=HTMLResponse)
def choose(request: Request, db: Session = Depends(get_db)):
    ready()
    token = token_for(db, need_user(request, db))
    if token is None:
        return RedirectResponse("/gmail/connect", 303)
    rows = []
    for item in ask(token, API, {"maxResults": 20}).get("messages", []):
        data = ask(token, f"{API}/{item['id']}", [("format", "metadata"), ("metadataHeaders", "From"), ("metadataHeaders", "Subject")])
        heads = {h["name"].lower(): h["value"] for h in data.get("payload", {}).get("headers", [])}
        rows.append({"id": item["id"], "sender": heads.get("from", "")[:120], "subject": heads.get("subject", "")[:160]})
    return page(request, "gmail.html", db, rows=rows)


@router.post("/gmail/check", response_class=HTMLResponse)
def check(request: Request, picked: list[str] = Form([]), form: str = Form(""), db: Session = Depends(get_db)):
    ready()
    user = need_user(request, db)
    check_form(request, form)
    token = token_for(db, user)
    if token is None:
        return RedirectResponse("/gmail/connect", 303)
    picked = [p for p in picked if re.fullmatch(r"[A-Za-z0-9_-]{1,64}", p)][:MAX_PICKED]
    if not picked:
        raise Problem("empty")
    guard(request, db, len(picked))
    results = []
    for message_id in picked:
        raw = ask(token, f"{API}/{message_id}", {"format": "raw"}).get("raw", "")
        try:
            result = scan.scan_message(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
            result["subject"]["url"] = result["subject"].get("worst_url") or result["subject"].get("sender") or "-"
            result["subject"].setdefault("domain", result["subject"].get("worst_domain") or result["subject"].get("sender") or "-")
            results.append(result)
        except scan.NothingToScan as exc:
            results.append({"kind": "email", "error": exc.code, "subject": {"url": ""}})
    return show(request, db, results, "text")


def revoke(db: Session, user_id: int) -> None:
    row = db.get(GmailToken, user_id)
    if row is None:
        return
    token = decrypt(row.token)
    if token:
        try:                                    # tell Google too; our copy goes either way
            call("POST", "https://oauth2.googleapis.com/revoke", data={"token": token})
        except Exception:
            pass
    db.delete(row)
    db.commit()


@router.post("/gmail/disconnect")
def disconnect(request: Request, form: str = Form(""), db: Session = Depends(get_db)):
    user = need_user(request, db)
    check_form(request, form)
    revoke(db, user.id)
    return RedirectResponse("/account", 303)
