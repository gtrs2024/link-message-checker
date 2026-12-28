"""Admin area: Google sign-in, plus a code from an authenticator app."""
from __future__ import annotations

import io
import time

import pyotp
import qrcode
import qrcode.image.svg
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..db import get_db
from ..lookups import blocklists, cache
from ..models import UsageCount, User, WrongResult
from ..scan import model_version
from ..security import client_ip, decrypt, encrypt, hit
from ..web import Problem, check_form, current_user, is_admin, page

router = APIRouter()
STAY = 3600             # ask for a new code after an hour


def admin_user(request: Request, db: Session) -> User:
    user = current_user(request, db)
    if not is_admin(user):
        raise Problem("not_found", 404)              # don't reveal that the page exists
    return user


def full_admin(request: Request, db: Session) -> User:
    user = admin_user(request, db)
    if not user.totp_last_step or time.time() - request.session.get("code_ok", 0) > STAY:
        raise Problem("not_allowed", 403)
    return user


@router.get("/admin", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)):
    user = admin_user(request, db)
    if not user.totp_last_step or time.time() - request.session.get("code_ok", 0) > STAY:
        if not user.totp_secret:
            user.totp_secret = encrypt(pyotp.random_base32())
            db.commit()
        secret = "" if user.totp_last_step else decrypt(user.totp_secret) or ""
        return page(request, "admin_code.html", db, secret=" ".join(secret[i:i + 4] for i in range(0, len(secret), 4)))
    days = db.scalars(select(UsageCount.day).distinct().order_by(UsageCount.day.desc()).limit(14)).all()
    usage = {d: {} for d in days}
    for row in db.scalars(select(UsageCount).where(UsageCount.day.in_(days))):
        usage[row.day][row.kind] = row.count
    kinds = sorted({k for d in usage.values() for k in d})
    lists = {n: blocklists.info(n) for n in blocklists.LISTS}
    return page(request, "admin.html", db, reports=db.scalars(select(WrongResult).order_by(WrongResult.reviewed, WrongResult.id.desc()).limit(200)).all(),
                waiting=db.scalar(select(func.count()).select_from(WrongResult).where(WrongResult.reviewed.is_(False))),
                health=cache.all_health(), usage=usage, kinds=kinds, version=model_version(), lists=lists, address=client_ip(request), enabled=blocklists.enabled())


@router.get("/admin/code.svg")
def code_picture(request: Request, db: Session = Depends(get_db)):
    user = admin_user(request, db)
    if user.totp_last_step or not user.totp_secret:           # only during set-up
        raise Problem("not_found", 404)
    uri = pyotp.TOTP(decrypt(user.totp_secret) or "").provisioning_uri(user.email, issuer_name="Phishing checker")
    out = io.BytesIO()
    qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage).save(out)
    return Response(out.getvalue(), media_type="image/svg+xml")


@router.post("/admin/code")
def enter_code(request: Request, code: str = Form(""), form: str = Form(""), db: Session = Depends(get_db)):
    user = admin_user(request, db)
    check_form(request, form)
    if not hit(db, f"admin{user.id}", "code", 5, 300):
        raise Problem("slow_down", 429)
    totp, step = pyotp.TOTP(decrypt(user.totp_secret or "") or pyotp.random_base32()), int(time.time()) // 30
    code = "".join(c for c in code if c.isdigit())
    # Allow one step either side for clock differences, but never the same code twice.
    used = next((s for s in (step - 1, step, step + 1) if s > user.totp_last_step and pyotp.utils.strings_equal(totp.generate_otp(s), code)), None)
    if used is None:
        raise Problem("not_allowed", 403)
    user.totp_last_step = used
    db.commit()
    request.session["code_ok"] = int(time.time())
    return RedirectResponse("/admin", 303)


@router.post("/admin/reports/{report_id}")
def review(request: Request, report_id: int, action: str = Form(""), form: str = Form(""), db: Session = Depends(get_db)):
    full_admin(request, db)
    check_form(request, form)
    if action == "delete":
        db.execute(delete(WrongResult).where(WrongResult.id == report_id))
    elif row := db.get(WrongResult, report_id):
        row.reviewed = action == "reviewed"
    db.commit()
    return RedirectResponse("/admin#reports", 303)
