"""Things every page needs: templates, language, the signed-in user."""
from __future__ import annotations

import secrets
from pathlib import Path

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import text
from sqlalchemy.orm import Session

from .config import get_settings
from .i18n import LANGUAGES, Translator
from .models import User, now

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")      # autoescape is on for .html


templates.env.filters |= {
    "number": lambda n: f"{n:,}",
    "percent": lambda x: f"{100 * x:.1f}%",
    "percent0": lambda x: f"{100 * x:.0f}%",
    # One row of the accuracy table, from a confusion matrix.
    "caught": lambda m: {"flagged": m["true_positive"], "total": m["true_positive"] + m["false_negative"],
                         "rate": m["recall"], "interval": m["recall_interval"]},
    "false_alarms": lambda m: {"flagged": m["false_positive"], "total": m["false_positive"] + m["true_negative"],
                               "rate": m["false_positive_rate"], "interval": m["false_positive_interval"]},
}


class Problem(Exception):
    """An error with words the user can act on."""

    def __init__(self, code: str, status: int = 400):
        self.code, self.status = code, status


def language(request: Request) -> str:
    chosen = request.cookies.get("lang", "")
    if chosen in LANGUAGES:
        return chosen
    first = request.headers.get("accept-language", "").split(",")[0].lower()
    return "hi" if first.startswith("hi") else "en"


def translator(request: Request) -> Translator:
    return Translator(language(request))


def current_user(request: Request, db: Session) -> User | None:
    uid = request.session.get("uid")
    user = db.get(User, uid) if uid else None
    if user and user.session_version == request.session.get("v"):
        return user
    return None


def need_user(request: Request, db: Session) -> User:
    user = current_user(request, db)
    if user is None:
        raise Problem("signed_out", 401)
    return user


def is_admin(user: User | None) -> bool:
    return bool(user and user.email.lower() in get_settings().admin_list)


def form_token(request: Request) -> str:
    """A second defence for signed-in forms, on top of the same-site check."""
    return request.session.setdefault("form", secrets.token_urlsafe(24))


def check_form(request: Request, token: str) -> None:
    if not secrets.compare_digest(token or "", request.session.get("form", "-")):
        raise Problem("server", 403)


def page(request: Request, name: str, db: Session | None = None, status: int = 200, **context) -> HTMLResponse:
    t = translator(request)
    user = current_user(request, db) if db is not None else None
    base = {"t": t, "lang": t.lang, "languages": LANGUAGES, "user": user, "admin": is_admin(user),
            "settings": get_settings(), "path": request.url.path,
            "form_token": form_token(request) if user else ""}
    response = templates.TemplateResponse(request, name, base | context, status_code=status)
    response.headers["Content-Language"] = t.lang
    response.headers["Vary"] = "Cookie, Accept-Language"
    return response


def count(db: Session, kind: str, n: int = 1) -> None:
    """Usage totals by day. No addresses, no visitors."""
    db.execute(text("INSERT INTO usage_counts (day, kind, count) VALUES (:d, :k, :n) ON CONFLICT (day, kind) "
                    "DO UPDATE SET count = usage_counts.count + :n"), {"d": now().date().isoformat(), "k": kind, "n": n})
    db.commit()
