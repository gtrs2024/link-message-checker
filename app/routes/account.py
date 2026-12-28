"""Sign-in with Google, history, API keys, export and deletion.

We never see or store a password. Authlib handles the sign-in protocol.
"""
from __future__ import annotations

import datetime as dt
import json

from authlib.integrations.starlette_client import OAuth, OAuthError
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..models import ApiKey, GmailToken, History, User
from ..security import new_api_key
from ..web import Problem, check_form, need_user, page, translator

router = APIRouter()
MAX_KEYS = 5
OPTIONS = {"scope": "openid email", "code_challenge_method": "S256"}
GOOGLE = "https://accounts.google.com/.well-known/openid-configuration"


def oauth() -> OAuth:
    s, client = get_settings(), OAuth()
    client.register("google", client_id=s.google_client_id, client_secret=s.google_client_secret,
                    server_metadata_url=GOOGLE, client_kwargs=dict(OPTIONS))
    return client


@router.get("/account", response_class=HTMLResponse)
def account(request: Request, db: Session = Depends(get_db)):
    return show(request, db)


def show(request: Request, db: Session, new_key: str = "", status: int = 200):
    from ..web import current_user
    user = current_user(request, db)
    keys = db.scalars(select(ApiKey).where(ApiKey.user_id == user.id).order_by(ApiKey.id)).all() if user else []
    linked = bool(user and db.get(GmailToken, user.id))
    return page(request, "account.html", db, status=status, keys=keys, new_key=new_key, gmail_linked=linked, max_keys=MAX_KEYS)


@router.get("/sign-in")
async def sign_in(request: Request):
    if not get_settings().accounts_enabled:
        raise Problem("not_found", 404)
    return await oauth().google.authorize_redirect(request, get_settings().public_url.rstrip("/") + "/sign-in/done")


@router.get("/sign-in/done")
async def signed_in(request: Request, db: Session = Depends(get_db)):
    if not get_settings().accounts_enabled:
        raise Problem("not_found", 404)
    try:
        token = await oauth().google.authorize_access_token(request)       # checks state, nonce and signature
    except OAuthError:
        return RedirectResponse("/account", 303)
    info = token.get("userinfo") or {}
    if not info.get("sub") or not info.get("email") or info.get("email_verified") is not True:
        return RedirectResponse("/account", 303)
    user = db.scalar(select(User).where(User.google_sub == info["sub"]))
    if user is None:
        user = User(google_sub=info["sub"], email=info["email"])
        db.add(user)
    user.email = info["email"]
    db.commit()
    request.session.clear()                                                  # a fresh session after signing in
    request.session.update(uid=user.id, v=user.session_version)
    return RedirectResponse("/account", 303)


@router.post("/sign-out")
def sign_out(request: Request, form: str = Form(""), db: Session = Depends(get_db)):
    need_user(request, db)
    check_form(request, form)
    request.session.clear()
    return RedirectResponse("/", 303)


@router.get("/history", response_class=HTMLResponse)
def history(request: Request, db: Session = Depends(get_db)):
    from ..web import current_user
    user = current_user(request, db)
    rows = db.scalars(select(History).where(History.user_id == user.id).order_by(History.id.desc()).limit(500)).all() if user else []
    return page(request, "history.html", db, rows=rows)


@router.post("/history/keep")
def keep_history(request: Request, keep: str = Form(""), form: str = Form(""), db: Session = Depends(get_db)):
    user = need_user(request, db)
    check_form(request, form)
    user.keep_history = keep == "yes"
    if not user.keep_history:
        db.execute(delete(History).where(History.user_id == user.id))
    db.commit()
    return RedirectResponse("/account", 303)


@router.post("/history/clear")
def clear_history(request: Request, form: str = Form(""), db: Session = Depends(get_db)):
    user = need_user(request, db)
    check_form(request, form)
    db.execute(delete(History).where(History.user_id == user.id))
    db.commit()
    return RedirectResponse("/history", 303)


@router.post("/account/keys", response_class=HTMLResponse)
def create_key(request: Request, name: str = Form(""), form: str = Form(""), db: Session = Depends(get_db)):
    user = need_user(request, db)
    check_form(request, form)
    if len(db.scalars(select(ApiKey.id).where(ApiKey.user_id == user.id)).all()) >= MAX_KEYS:
        return show(request, db, status=409)
    key, prefix, hashed = new_api_key()
    db.add(ApiKey(user_id=user.id, name=name.strip()[:60] or "Key", prefix=prefix, key_hash=hashed))
    db.commit()
    return show(request, db, new_key=key)


@router.post("/account/keys/{key_id}/delete")
def delete_key(request: Request, key_id: int, form: str = Form(""), db: Session = Depends(get_db)):
    user = need_user(request, db)
    check_form(request, form)
    db.execute(delete(ApiKey).where(ApiKey.id == key_id, ApiKey.user_id == user.id))
    db.commit()
    return RedirectResponse("/account", 303)


@router.get("/account/export")
def export(request: Request, db: Session = Depends(get_db)):
    user = need_user(request, db)

    def rows(table, *columns):
        return [{c: (v.isoformat() if isinstance(v := getattr(r, c), dt.datetime) else v) for c in columns}
                for r in db.scalars(select(table).where(table.user_id == user.id))]
    data = {"email": user.email, "created": user.created.isoformat(), "keep_history": user.keep_history,
            "history": rows(History, "kind", "domain", "score", "label", "created"),
            "api_keys": rows(ApiKey, "name", "prefix", "created", "last_used"),
            "gmail_connected": db.get(GmailToken, user.id) is not None}
    return Response(json.dumps(data, indent=2, ensure_ascii=False), media_type="application/json",
                    headers={"Content-Disposition": 'attachment; filename="my-data.json"'})


@router.post("/account/delete", response_class=HTMLResponse)
def delete_account(request: Request, confirm: str = Form(""), form: str = Form(""), db: Session = Depends(get_db)):
    user = need_user(request, db)
    check_form(request, form)
    if confirm.strip().upper() != "DELETE":
        return RedirectResponse("/account", 303)
    from .gmail import revoke
    revoke(db, user.id)
    for table in (History, ApiKey, GmailToken):         # spelled out, not left to the database
        db.execute(delete(table).where(table.user_id == user.id))
    db.execute(delete(User).where(User.id == user.id))
    db.commit()
    request.session.clear()
    t = translator(request)
    return page(request, "message.html", None, title=t("account.title"), message=t("account.deleted"))
