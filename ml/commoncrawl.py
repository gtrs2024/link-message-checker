"""Sample genuine URLs *with paths* from the Common Crawl index.

Why: every genuine URL in PhiUSIIL is a bare "https://www.site.com" homepage.
A model trained on that alone learns "a path means phishing", which is wrong.

This reads small random pieces of Common Crawl's index files (lists of page
addresses). It never contacts the pages themselves.

Run:  python -m ml.commoncrawl
"""
from __future__ import annotations

import gzip
import json
import random
import re
import urllib.request
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .download import HEADERS, RAW, tls

CRAWL = "CC-MAIN-2026-51"
BASE = f"https://data.commoncrawl.org/cc-index/collections/{CRAWL}/indexes/"
PIECE = 420_000          # bytes per random piece
PIECES = 330
GZIP_START = b"\x1f\x8b\x08"
OUT = RAW / "commoncrawl_urls.txt.gz"
CONTEXT = tls()


def get(url: str, start: int | None = None, length: int = 0) -> tuple[bytes, int]:
    headers = dict(HEADERS)
    if start is not None:
        headers["Range"] = f"bytes={start}-{start + length - 1}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30, context=CONTEXT) as r:
        total = int((r.headers.get("Content-Range") or "/0").split("/")[-1] or 0)
        return r.read(length or -1), total


def piece(job: tuple[int, float]) -> list[str]:
    """One random slice of one index file -> the URLs listed in it."""
    number, where = job
    url = f"{BASE}cdx-{number:05d}.gz"
    try:
        _, total = get(url, 0, 1)
        data, _ = get(url, int(where * max(1, total - PIECE)), PIECE)
    except Exception:
        return []
    urls, at = [], data.find(GZIP_START)
    while at != -1:
        try:
            text = zlib.decompressobj(31).decompress(data[at:]).decode("utf-8", "replace")
        except zlib.error:                         # not a real block start
            at = data.find(GZIP_START, at + 1)
            continue
        for line in text.split("\n"):
            m = re.search(r'\{.*\}', line)
            if m:
                try:
                    row = json.loads(m.group())
                except ValueError:
                    continue
                if row.get("status") == "200":
                    urls.append(row["url"])
        at = data.find(GZIP_START, at + 1)
    return urls


def main() -> None:
    rng = random.Random(7)
    jobs = [(i % 300, rng.random()) for i in range(PIECES)]
    with ThreadPoolExecutor(4) as pool, gzip.open(OUT, "wt", encoding="utf-8") as f:
        count = 0
        for urls in pool.map(piece, jobs):
            f.writelines(u.replace("\n", "") + "\n" for u in urls)
            count += len(urls)
    print(f"{count} URLs from {PIECES} random index pieces of {CRAWL}")


if __name__ == "__main__":
    main()
