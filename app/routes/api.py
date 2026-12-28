"""The public API. Needs a personal key, made on the Account page."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import scan
from ..checks.url_check import check_address
from ..checks.urltools import defang, parse
from ..config import get_settings
from ..db import get_db
from ..i18n import Translator
from ..models import ApiKey, now
from ..risk import decide
from ..security import hash_key, hit, visitor_id
from ..web import Problem, count, page
from .pages import run

router = APIRouter()


class Row(BaseModel):
    check: str
    code: str
    status: str
    effect: str
    text: str


class Result(BaseModel):
    kind: str = "url"
    url: str = Field("", description="Defanged. Never a working link.")
    score: int | None = None
    label: str = "error"
    advice: str = ""
    partial: bool = False
    checks: list[Row] = []
    services: list[str] = []
    model: str = ""
    error: str | None = None


class CheckURLs(BaseModel):
    urls: list[str] = Field(min_length=1, max_length=50, description="1 to 50 addresses")
    lang: str = Field("en", pattern="^(en|hi)$")


class CheckMessage(BaseModel):
    text: str = Field(min_length=1, max_length=1_000_000, description="An email or message, with or without headers")
    lang: str = Field("en", pattern="^(en|hi)$")


class Results(BaseModel):
    results: list[Result]


def api_key(request: Request, db: Session) -> ApiKey:
    kind, _, key = request.headers.get("authorization", "").partition(" ")
    row = db.scalar(select(ApiKey).where(ApiKey.key_hash == hash_key(key.strip()))) if kind.lower() == "bearer" and key else None
    if row is None:
        hit(db, visitor_id(request), "bad-key", 0, 60)
        raise Problem("signed_out", 401)
    return row


def spend(db: Session, key: ApiKey, cost: int) -> None:
    s = get_settings()
    who = f"key{key.id}"
    if not (hit(db, who, "api-min", s.api_per_minute, 60) and hit(db, who, "api-day", s.api_per_day, 86400, cost)):
        raise Problem("slow_down", 429)
    key.last_used = now()
    db.commit()


def public(r: dict, lang: str) -> Result:
    t = Translator(lang)
    if "error" in r:
        return Result(error=r["error"], advice=t("error." + r["error"]))
    s = r["subject"]
    return Result(kind=r["kind"], url=s.get("url") or s.get("worst_url") or "", score=r["score"], label=r["label"],
                  advice=t("advice." + r["label"]), partial=r["partial"], services=r["services"], model=r["model"],
                  checks=[Row(check=x["check"], code=x["code"], status=x["status"], effect=x["effect"], text=t.finding(x)) for x in r["rows"]])


@router.post("/api/v1/urls", response_model=Results, tags=["API"])
def check_urls(body: CheckURLs, request: Request, db: Session = Depends(get_db)):
    """Check 1 to 50 links. Each link counts once towards the daily limit."""
    spend(db, api_key(request, db), len(body.urls))
    results = scan.scan_bulk([u for u in body.urls if u.strip()] or [""])
    count(db, "api_link", len(results))
    return Results(results=[public(r, body.lang) for r in results])


@router.post("/api/v1/message", response_model=Result, tags=["API"])
def check_message(body: CheckMessage, request: Request, db: Session = Depends(get_db)):
    """Check one email or message. The text is not stored or sent anywhere."""
    spend(db, api_key(request, db), 1)
    count(db, "api_message")
    return public(run(scan.scan_message, body.text), body.lang)


@router.get("/api-docs", response_class=HTMLResponse, include_in_schema=False)
def docs(request: Request, db: Session = Depends(get_db)):
    # A real answer, worked out here from the address alone, so the example can't go out of date.
    from ..web import language
    url = parse("https://mybannk-login.example/verify")
    value, findings = check_address(url)
    risk = decide(value, None, None, any_failed=True)
    result = public({"kind": "url", "score": risk.score, "label": risk.label, "partial": True, "services": [], "model": scan.model_version(),
                     "rows": [f.public() for f in findings][:2], "subject": {"url": defang(url)}}, language(request))
    sample = json.dumps({"results": [result.model_dump()]}, indent=2, ensure_ascii=False)
    return page(request, "api.html", db, sample=sample)
