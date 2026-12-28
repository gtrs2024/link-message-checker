"""Every table. Nothing here can hold email text, uploaded files or full URLs."""
from __future__ import annotations

import datetime as dt

from sqlalchemy import DateTime, ForeignKey, Integer, LargeBinary, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base


def now() -> dt.datetime:
    return dt.datetime.now(dt.UTC).replace(tzinfo=None)      # stored as plain UTC


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    google_sub: Mapped[str] = mapped_column(String(64), unique=True)
    email: Mapped[str] = mapped_column(String(320))
    created: Mapped[dt.datetime] = mapped_column(DateTime, default=now)
    keep_history: Mapped[bool] = mapped_column(default=False)
    totp_secret: Mapped[str | None] = mapped_column(Text)     # encrypted, admins only
    totp_last_step: Mapped[int] = mapped_column(Integer, default=0)   # stops a code being reused
    session_version: Mapped[int] = mapped_column(Integer, default=1)  # bump to sign out everywhere


class History(Base):
    __tablename__ = "history"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(10))
    domain: Mapped[str] = mapped_column(String(300))          # defanged domain only
    score: Mapped[int] = mapped_column(Integer)
    label: Mapped[str] = mapped_column(String(20))
    created: Mapped[dt.datetime] = mapped_column(DateTime, default=now)


class ApiKey(Base):
    __tablename__ = "api_keys"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(60))
    prefix: Mapped[str] = mapped_column(String(12))           # shown so the user can tell keys apart
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created: Mapped[dt.datetime] = mapped_column(DateTime, default=now)
    last_used: Mapped[dt.datetime | None] = mapped_column(DateTime)


class GmailToken(Base):
    __tablename__ = "gmail_tokens"
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    token: Mapped[str] = mapped_column(Text)                  # encrypted
    expires: Mapped[dt.datetime] = mapped_column(DateTime)


class WrongResult(Base):
    __tablename__ = "wrong_results"
    id: Mapped[int] = mapped_column(primary_key=True)
    url: Mapped[str] = mapped_column(String(400))             # defanged, no query string
    score: Mapped[int] = mapped_column(Integer)
    verdict: Mapped[str] = mapped_column(String(12))          # "genuine" or "phishing"
    created: Mapped[dt.datetime] = mapped_column(DateTime, default=now, index=True)
    reviewed: Mapped[bool] = mapped_column(default=False)


class LookupCache(Base):
    __tablename__ = "lookup_cache"
    key: Mapped[str] = mapped_column(String(300), primary_key=True)
    value: Mapped[str] = mapped_column(Text)
    expires: Mapped[dt.datetime] = mapped_column(DateTime, index=True)


class SavedList(Base):
    """A copy of each downloaded blocklist (hashes only). Free hosts wipe their
    disk whenever they sleep, and the list owners ask for few downloads."""
    __tablename__ = "saved_lists"
    name: Mapped[str] = mapped_column(String(30), primary_key=True)
    updated: Mapped[dt.datetime] = mapped_column(DateTime)
    data: Mapped[bytes] = mapped_column(LargeBinary)


class LookupHealth(Base):
    __tablename__ = "lookup_health"
    service: Mapped[str] = mapped_column(String(30), primary_key=True)
    ok: Mapped[int] = mapped_column(Integer, default=0)
    failed: Mapped[int] = mapped_column(Integer, default=0)
    last_ok: Mapped[dt.datetime | None] = mapped_column(DateTime)
    last_failed: Mapped[dt.datetime | None] = mapped_column(DateTime)
    last_error: Mapped[str] = mapped_column(String(80), default="")   # error type only


class RateCounter(Base):
    __tablename__ = "rate_counters"
    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    count: Mapped[int] = mapped_column(Integer, default=0)
    expires: Mapped[dt.datetime] = mapped_column(DateTime, index=True)


class UsageCount(Base):
    __tablename__ = "usage_counts"
    day: Mapped[str] = mapped_column(String(10), primary_key=True)
    kind: Mapped[str] = mapped_column(String(20), primary_key=True)
    count: Mapped[int] = mapped_column(Integer, default=0)
