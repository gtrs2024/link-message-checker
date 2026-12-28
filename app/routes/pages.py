"""The checker, reports, and the plain pages."""
from __future__ import annotations

import csv
import io
import json
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.orm import Session

from .. import scan
from ..checks.brands import brands
from ..checks.urltools import BadURL
from ..config import get_settings
from ..db import get_db
from ..i18n import LANGUAGES
from ..lookups import blocklists
from ..models import History, WrongResult
from ..report import bulk_summary, make_csv, make_pdf, subject_rows, when
from ..security import allow_scan, hit, read_result, sign_result, visitor_id
from ..web import Problem, count, current_user, language, page, translator

router = APIRouter()
MODELS = Path(__file__).resolve().parents[2] / "models"


@router.head("/")
@router.get("/", response_class=HTMLResponse)
def home(request: Request, db: Session = Depends(get_db)):
    return page(request, "scan.html", db, tab="text")


def guard(request: Request, db: Session, cost: int = 1) -> None:
    if not allow_scan(db, visitor_id(request), cost):
        raise Problem("slow_down", 429)


def show(request: Request, db: Session, results: list[dict], tab: str) -> HTMLResponse:
    """The result, as a piece of the page for our script or as a full page."""
    blocklists.refresh_if_old()
    remember(request, db, results)
    t = translator(request)
    context = {"results": results, "r": results[0] if len(results) == 1 and "error" not in results[0] else None,
               "token": sign_result({"results": results}), "subject_rows": subject_rows, "when": when,
               "summary": bulk_summary(results, t) if len(results) != 1 or "error" in results[0] else "", "tab": tab}
    name = "_result.html" if request.headers.get("x-fragment") == "1" else "scan.html"
    return page(request, name, db, **context)


def remember(request: Request, db: Session, results: list[dict]) -> None:
    good = [r for r in results if "error" not in r]
    if good:
        count(db, good[0]["kind"] if len(results) == 1 else "bulk_link", len(good))
        for r in good:
            count(db, "label_" + r["label"])
    user = current_user(request, db)
    if user and user.keep_history:
        for r in good:
            s = r["subject"]
            db.add(History(user_id=user.id, kind=r["kind"], score=r["score"], label=r["label"],
                           domain=(s.get("domain") or s.get("worst_domain") or s.get("sender") or "-")[:300]))
        db.commit()


def run(job, *args):
    try:
        return job(*args)
    except (BadURL, scan.NothingToScan) as exc:
        raise Problem(exc.code) from None


@router.post("/check", response_class=HTMLResponse)
def check_text(request: Request, text: str = Form(""), db: Session = Depends(get_db)):
    if not text.strip():
        raise Problem("empty")
    lines = scan.split_bulk(text)
    # Several addresses pasted into the main box: treat them as a list.
    if 1 < len(lines) <= get_settings().max_bulk and all(looks_like_url(x) for x in lines):
        guard(request, db, len(lines))
        return show(request, db, scan.scan_bulk(lines), "text")
    guard(request, db)
    return show(request, db, [run(scan.scan_anything, text)], "text")


def looks_like_url(text: str) -> bool:
    try:
        scan.parse(text)
        return True
    except BadURL:
        return False


async def read_upload(upload: UploadFile | None, limit: int) -> bytes:
    if upload is None or not upload.filename:
        raise Problem("empty")
    data = await upload.read(limit + 1)
    await upload.close()
    if len(data) > limit:
        raise Problem("too_big", 413)
    if not data:
        raise Problem("empty")
    return data


@router.post("/check/file", response_class=HTMLResponse)
async def check_file(request: Request, file: UploadFile | None = File(None), db: Session = Depends(get_db)):
    from fastapi.concurrency import run_in_threadpool
    guard(request, db)
    is_mail = bool(file and (file.filename or "").lower().endswith(".eml"))
    s = get_settings()
    data = await read_upload(file, s.max_email_bytes if is_mail else s.max_upload_bytes)
    job = (scan.scan_message, data) if is_mail else (scan.scan_file, file.filename, data)
    return show(request, db, [await run_in_threadpool(run, *job)], "file")


@router.post("/check/qr", response_class=HTMLResponse)
async def check_qr(request: Request, image: UploadFile | None = File(None), db: Session = Depends(get_db)):
    from fastapi.concurrency import run_in_threadpool
    guard(request, db)
    data = await read_upload(image, get_settings().max_upload_bytes)
    return show(request, db, [await run_in_threadpool(run, scan.scan_qr, data)], "qr")


def read_csv(data: bytes) -> list[str]:
    try:
        text = data.decode("utf-8-sig")
        rows = [r for r in csv.reader(io.StringIO(text)) if any(c.strip() for c in r)]
    except (UnicodeDecodeError, csv.Error):
        raise Problem("bad_csv") from None
    if not rows:
        raise Problem("empty")
    head = [c.strip().lower() for c in rows[0]]
    column = next((i for i, c in enumerate(head) if c in ("url", "urls", "link", "links")), None)
    body = rows if column is None else rows[1:]
    return [r[column or 0].strip() for r in body if len(r) > (column or 0) and r[column or 0].strip()]


@router.post("/check/bulk", response_class=HTMLResponse)
async def check_bulk(request: Request, urls: str = Form(""), file: UploadFile | None = File(None), db: Session = Depends(get_db)):
    from fastapi.concurrency import run_in_threadpool
    items = scan.split_bulk(urls)
    if file is not None and file.filename:
        items += read_csv(await read_upload(file, 500_000))
    items = list(dict.fromkeys(items))
    if not items:
        raise Problem("empty")
    if len(items) > get_settings().max_bulk:
        raise Problem("too_many")
    guard(request, db, len(items))
    return show(request, db, await run_in_threadpool(scan.scan_bulk, items), "bulk")


@router.post("/report.{kind}")
def download(request: Request, kind: str, token: str = Form(""), db: Session = Depends(get_db)):
    if kind not in ("pdf", "csv"):
        raise Problem("not_found", 404)
    if not hit(db, visitor_id(request), "report", 20, 60):
        raise Problem("slow_down", 429)
    data = read_result(token)
    if data is None:
        raise Problem("expired", 410)
    lang, results = language(request), data["results"]
    body = make_pdf(results, lang) if kind == "pdf" else make_csv(results, lang)
    stamp = next((r["time"][:10] for r in results if "time" in r), "report")
    media = "application/pdf" if kind == "pdf" else "text/csv; charset=utf-8"
    return Response(body, media_type=media, headers={"Content-Disposition": f'attachment; filename="phishing-report-{stamp}.{kind}"'})


@router.post("/wrong", response_class=HTMLResponse)
def wrong_result(request: Request, token: str = Form(""), verdict: str = Form(""), consent: str = Form(""),
                 db: Session = Depends(get_db)):
    if consent != "yes" or verdict not in ("genuine", "phishing"):
        raise Problem("need_consent")
    if not hit(db, visitor_id(request), "wrong", 10, 3600):
        raise Problem("slow_down", 429)
    data = read_result(token)
    if data is None:
        raise Problem("expired", 410)
    r = data["results"][0]
    address = r["subject"].get("url_short") or r["subject"].get("worst_url_short")
    if not address:
        raise Problem("no_url")
    db.add(WrongResult(url=address[:400], score=r["score"], verdict=verdict))
    db.commit()
    name = "_thanks.html" if request.headers.get("x-fragment") == "1" else "message.html"
    return page(request, name, db, title=translator(request)("wrong.title"), message=translator(request)("wrong.thanks"))


@router.get("/language/{code}")
def set_language(code: str, next: str = "/"):
    # Only our own pages: "//evil.example" and "/\evil.example" would leave the site.
    safe = next if next.startswith("/") and not next.startswith(("//", "/\\")) and "\n" not in next else "/"
    response = RedirectResponse(safe, 303)
    if code in LANGUAGES:
        response.set_cookie("lang", code, max_age=31536000, samesite="lax", httponly=True, secure=get_settings().production)
    return response


def metrics() -> dict | None:
    path = MODELS / "metrics.json"
    return json.loads(path.read_text()) if path.exists() else None


@router.get("/about", response_class=HTMLResponse)
def about(request: Request, db: Session = Depends(get_db)):
    return page(request, "about.html", db, m=metrics(), version=scan.model_version(), brand_count=len(brands()))


@router.get("/privacy", response_class=HTMLResponse)
def privacy(request: Request, db: Session = Depends(get_db)):
    return page(request, "privacy.html", db)


@router.get("/link", response_class=HTMLResponse)
def from_extension(request: Request, db: Session = Depends(get_db)):
    """Opened by the browser extension. The link is after "#", so it never
    reaches the server until the page submits it like any other check."""
    return page(request, "scan.html", db, tab="text", from_extension=True)


@router.head("/healthz")
@router.get("/healthz")
def healthz():
    return {"ok": True, "model": scan.model_version()}
