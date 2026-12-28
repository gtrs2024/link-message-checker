"""Database connection. SQLite on a laptop, PostgreSQL on the live site."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import get_settings


class Base(DeclarativeBase):
    pass


def make_engine(url: str):
    if url.startswith("sqlite"):
        engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 10})

        @event.listens_for(engine, "connect")
        def _pragmas(conn, _record):
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA journal_mode=WAL")
        return engine
    # Free databases sleep, so check a connection before using it. Prepared statements
    # are off because they can fail behind a shared connection pooler.
    return create_engine(url, pool_size=3, max_overflow=2, pool_pre_ping=True, pool_recycle=240,
                         connect_args={"prepare_threshold": None})


engine = make_engine(get_settings().sqlalchemy_url)
SessionLocal = sessionmaker(engine, expire_on_commit=False)


def create_tables() -> None:
    from . import models  # noqa: F401  (registers the tables)
    Base.metadata.create_all(engine)


def get_db() -> Iterator[Session]:
    with SessionLocal() as db:
        yield db


@contextmanager
def session() -> Iterator[Session]:
    """For code that runs outside a request, such as lookups in threads."""
    with SessionLocal() as db:
        yield db
        db.commit()
