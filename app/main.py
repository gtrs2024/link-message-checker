"""The web app. Start it with:  uvicorn app.main:app --reload"""
from __future__ import annotations

import logging
import threading
import traceback
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import delete
from starlette.exceptions import HTTPException
from starlette.middleware.sessions import SessionMiddleware

import datetime as dt

from .checks import email_check, url_check
from .config import get_settings
from .db import create_tables, session
from .lookups import blocklists
from .models import GmailToken, LookupCache, RateCounter, WrongResult, now
from .routes import account, admin, api, gmail, pages
from .security import SecurityMiddleware
from .web import Problem, page, translator

log = logging.getLogger("checker")
settings = get_settings()


def clean_up() -> None:
    """Delete what has passed its time limit."""
    with session() as db:
        for table in (LookupCache, RateCounter, GmailToken):
            db.execute(delete(table).where(table.expires < now()))
        db.execute(delete(WrongResult).where(WrongResult.created < now() - dt.timedelta(days=settings.report_keep_days)))


def clean_up_every_hour(stop: threading.Event) -> None:
    while True:
        try:
            clean_up()
        except Exception as exc:
            log.error("clean-up failed: %s", type(exc).__name__)
        if stop.wait(3600):
            return


@asynccontextmanager
async def lifespan(_app: FastAPI):
    create_tables()
    url_check.load_model()
    email_check.load_model()
    url_check.popular_domains()
    blocklists.refresh_if_old()
    stop = threading.Event()
    threading.Thread(target=clean_up_every_hour, args=(stop,), daemon=True).start()
    yield
    stop.set()


app = FastAPI(title="Phishing risk checker", version="1.0", lifespan=lifespan, docs_url=None, redoc_url=None,
              description="Checks links and messages for signs of phishing. Submitted links are never opened.")


class QuietErrors:
    """Log what kind of error happened and where, but never its message: the
    message could contain something a visitor pasted."""

    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        started = False

        async def watch(message):
            nonlocal started
            started = started or message["type"] == "http.response.start"
            await send(message)
        try:
            await self.inner(scope, receive, watch)
        except Exception as exc:
            if type(exc).__name__ == "TooLarge":
                raise
            last = traceback.extract_tb(exc.__traceback__)[-1]
            log.error("%s at %s:%s", type(exc).__name__, Path(last.filename).name, last.lineno)
            if not started:
                response = problem_page(Request(scope), "server", 500)
                await response(scope, receive, send)


def problem_page(request: Request, code: str, status: int):
    words = translator(request)("error." + code)
    if request.url.path.startswith("/api/"):
        return JSONResponse({"error": code, "message": words}, status)
    if request.headers.get("x-fragment") == "1":
        return page(request, "_problem.html", status=status, message=words)
    return page(request, "message.html", status=status, title=translator(request)("error.title"), message=words)


@app.exception_handler(Problem)
def on_problem(request: Request, exc: Problem):
    return problem_page(request, exc.code, exc.status)


@app.exception_handler(RequestValidationError)
def on_bad_input(request: Request, exc: RequestValidationError):
    if request.url.path.startswith("/api/"):       # name the field, but don't echo what was sent
        fields = sorted({".".join(str(x) for x in e["loc"][1:]) or "body" for e in exc.errors()})
        return JSONResponse({"error": "bad_request", "message": "Check these fields: " + ", ".join(fields)}, 422)
    return problem_page(request, "empty", 400)


@app.exception_handler(HTTPException)
def on_http_error(request: Request, exc: HTTPException):
    return problem_page(request, "not_found" if exc.status_code in (404, 405) else "server", exc.status_code)


app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static")
for module in (pages, account, gmail, admin):
    app.include_router(module.router, include_in_schema=False)
app.include_router(api.router)

# Outermost last: size limits and headers, then the session cookie, then errors.
app.add_middleware(QuietErrors)
app.add_middleware(SessionMiddleware, secret_key=settings.secret_key, session_cookie="session", max_age=14 * 86400,
                   same_site="lax", https_only=settings.production)
app.add_middleware(SecurityMiddleware, max_body=settings.max_upload_bytes + 200_000)
