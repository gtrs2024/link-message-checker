"""Blocklists that we download and search on our own server, so nothing about a
scan leaves it. Update them with:  python -m app.lookups.blocklists

Entries are stored as short hashes. That keeps memory small, and means the
repository never contains a list of live phishing links.
"""
from __future__ import annotations

import csv
import datetime as dt
import gzip
import hashlib
import io
import json
import tempfile
import threading
from functools import lru_cache
from pathlib import Path

import numpy as np
from sqlalchemy import select

from ..checks.urltools import BadURL, ParsedURL, parse
from ..config import get_settings
from ..db import session
from ..models import SavedList
from . import cache
from .http import call

FOLDER = Path(__file__).resolve().parents[2] / "data" / "blocklist"
SPARE = Path(tempfile.gettempdir()) / "checker-blocklist"      # for hosts where the site can't write to its own folder
MAX_AGE = dt.timedelta(days=14)          # an older list is "couldn't check", not "clear"
REFRESH = dt.timedelta(hours=24)
RETRY = {"phishing_database": 1800, "phishtank": 6 * 3600}      # seconds between download attempts
LISTS = {
    "phishing_database": {
        "links": "https://phish.co.za/latest/phishing-links-ACTIVE.txt",
        "domains": "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"},
    "phishtank": {"links": "https://data.phishtank.com/data/online-valid.csv.gz"},
}


def short_hash(text: str) -> int:
    return int.from_bytes(hashlib.sha256(text.encode()).digest()[:8], "big")


def url_key(url: ParsedURL) -> str:
    """host + path, ignoring http/https, "www." and a final slash."""
    return url.host.removeprefix("www.") + url.path.rstrip("/")


def _hashes(urls) -> np.ndarray:
    out = set()
    for raw in urls:
        try:
            p = parse(raw)
        except BadURL:
            continue
        # A bare address of a big site or a shortener would block far too much.
        if p.path.strip("/") or not _too_broad(p):
            out.add(short_hash(url_key(p)))
    return np.array(sorted(out), dtype=np.uint64)


def _host_hashes(names) -> np.ndarray:
    """The same for plain host names. Skips the full parser: 350,000 names would
    keep a small free server busy for minutes."""
    from ..checks.brands import official_domains
    from ..checks.url_check import popular_domains, shorteners
    skip = popular_domains() | shorteners() | official_domains()
    names = (n.strip().lower().strip(".").removeprefix("www.") for n in names)
    return np.array(sorted({short_hash(n) for n in names if "." in n and n not in skip}), dtype=np.uint64)


def _too_broad(p: ParsedURL) -> bool:
    from ..checks.brands import is_official
    from ..checks.url_check import is_popular, is_shortener
    return is_popular(p) or is_shortener(p) or is_official(p)


def _writable() -> Path:
    for folder in (FOLDER, SPARE):
        try:
            folder.mkdir(parents=True, exist_ok=True)
            (folder / ".try").touch()
            return folder
        except OSError:
            continue
    raise OSError("no folder to write to")


def _newest(name: str) -> Path | None:
    """The folder with the newer copy of a list."""
    found = [f for f in (FOLDER, SPARE) if (f / f"{name}.npz").exists() and (f / f"{name}.json").exists()]
    return max(found, key=lambda f: json.loads((f / f"{name}.json").read_text())["updated"], default=None)


def build(name: str, links: list[str], domains: list[str]) -> dict:
    folder = _writable()
    data = {"links": _hashes(links), "domains": _host_hashes(domains)}
    part = folder / f"{name}.part.npz"
    np.savez_compressed(part, **data)
    part.replace(folder / f"{name}.npz")
    info = {"updated": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
            "links": int(len(data["links"])), "domains": int(len(data["domains"]))}
    (folder / f"{name}.json").write_text(json.dumps(info))
    _load.cache_clear()
    return info


def _keep_copy(name: str) -> None:
    updated = _load(name)["updated"].replace(tzinfo=None)
    with session() as db:
        db.merge(SavedList(name=name, updated=updated, data=(_newest(name) / f"{name}.npz").read_bytes()))


def _use_copy(name: str) -> None:
    """After a restart, take the database copy if it is newer than the file."""
    here = _load(name)
    with session() as db:
        updated = db.scalar(select(SavedList.updated).where(SavedList.name == name))
        if updated is None or (here and here["updated"].replace(tzinfo=None) >= updated):
            return
        data = db.get(SavedList, name).data
    folder = _writable()
    part = folder / f"{name}.part.npz"
    part.write_bytes(data)
    with np.load(part) as z:
        info = {"updated": updated.replace(tzinfo=dt.UTC).isoformat(timespec="seconds"),
                "links": len(z["links"]), "domains": len(z["domains"])}
    part.replace(folder / f"{name}.npz")
    (folder / f"{name}.json").write_text(json.dumps(info))
    _load.cache_clear()


def _download(url: str) -> bytes:
    reply = call("GET", url, timeout=60, max_bytes=80_000_000)
    if reply.status_code == 302 and "phishtank" in url:      # PhishTank hands over to its own CDN
        reply = call("GET", reply.headers["location"], timeout=60, max_bytes=80_000_000)
    if reply.status_code != 200:
        raise RuntimeError(f"http_{reply.status_code}")
    return reply.content


def update(name: str) -> dict:
    try:
        if name == "phishtank":
            rows = csv.DictReader(io.StringIO(gzip.decompress(_download(LISTS[name]["links"])).decode("utf-8", "replace")))
            info = build(name, [r["url"] for r in rows if r.get("verified") == "yes"], [])
        else:
            links = _download(LISTS[name]["links"]).decode("utf-8", "replace").split()
            domains = _download(LISTS[name]["domains"]).decode("utf-8", "replace").split()
            if len(links) < 1000:
                raise RuntimeError("list looks empty")
            info = build(name, links, domains)
    except Exception as exc:
        cache.health(name, str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__)
        raise
    cache.health(name)
    _keep_copy(name)
    return info


@lru_cache(maxsize=4)
def _load(name: str) -> dict | None:
    folder = _newest(name)
    if folder is None:
        return None
    with np.load(folder / f"{name}.npz") as z:
        data = {k: z[k] for k in z.files}
    info = json.loads((folder / f"{name}.json").read_text())
    return data | {"updated": dt.datetime.fromisoformat(info["updated"]), "info": info}


def info(name: str) -> dict | None:
    data = _load(name)
    return data["info"] if data else None


def _contains(array: np.ndarray, text: str) -> bool:
    h = np.uint64(short_hash(text))
    i = int(np.searchsorted(array, h))
    return i < len(array) and array[i] == h


def is_listed(name: str, url: ParsedURL) -> bool:
    """True on a match. Raises if the list is missing or too old."""
    data = _load(name)
    if data is None or dt.datetime.now(dt.UTC) - data["updated"] > MAX_AGE:
        raise RuntimeError("list missing or out of date")
    key = url_key(url)
    if _contains(data["links"], key):
        return True
    host = url.host.removeprefix("www.")
    # The exact host, then the registered domain (but not a whole shared host).
    names = {host} | ({url.registered_domain} if url.registered_domain else set())
    return any(_contains(data["domains"], n) for n in names if n)


def enabled() -> list[str]:
    return ["phishing_database"] + (["phishtank"] if get_settings().phishtank_enabled else [])


_refreshing = threading.Lock()


def _old(name: str) -> bool:
    data = _load(name)
    return data is None or dt.datetime.now(dt.UTC) - data["updated"] > REFRESH


def refresh_if_old(starting: bool = False) -> None:
    """Called when the app starts and now and then after scans. Runs in the background.
    On Vercel nothing runs between visits, so a daily job downloads the lists
    (app/routes/tasks.py) and this only picks up its copy from the database."""
    on_vercel = bool(get_settings().vercel)

    def work():
        if not _refreshing.acquire(blocking=False):
            return
        try:
            for name in enabled():
                if not _old(name):
                    continue
                _use_copy(name)
                if _old(name) and not on_vercel:
                    if cache.get(f"listtry:{name}") is None:
                        cache.put(f"listtry:{name}", 1, RETRY[name])
                        try:
                            update(name)
                        except Exception:
                            pass                                     # recorded in lookup health
        finally:
            _refreshing.release()
    if starting and on_vercel and _load("phishing_database") is None:
        work()                               # a first visitor shouldn't get "couldn't check"
    else:
        threading.Thread(target=work, daemon=True).start()


if __name__ == "__main__":
    from ..db import create_tables
    create_tables()
    for list_name in enabled():
        try:
            print(list_name, update(list_name))
        except Exception as exc:                 # one list being down must not stop a deployment
            print(list_name, "could not be downloaded:", exc or type(exc).__name__, "- the site will try again by itself")
