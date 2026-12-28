"""Build the URL training, validation and test sets.

* Split by registered domain, so no site appears on both sides.
* Genuine homepages and genuine pages with paths are mixed so that the share of
  addresses with a path is the same for genuine and phishing. Otherwise the
  model could cheat by looking for a path.
* The recent test set (PhishTank and genuine login pages) shares no domain with
  the training data.

Run:  python -m ml.prepare_urls
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import json
import random
import zipfile
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd

from app.checks.url_features import features, on_shared_host
from app.checks.urltools import BadURL, parse
from .loginpages import LOGIN

RAW, WORK = Path("data/raw"), Path("data/work")
PER_DOMAIN = 5          # at most this many addresses from one domain
RECENT_DAYS = 60


def read(urls: list[str]) -> list[tuple | None]:
    """URL text -> (domain, has a path?, on shared hosting?, features)."""
    out = []
    for u in urls:
        try:
            p = parse(u)
            out.append((p.registered_domain or p.host, p.path.strip("/") != "" or bool(p.query),
                        on_shared_host(p), features(p)))
        except (BadURL, ValueError):
            out.append(None)
    return out


def bucket(domain: str, salt: str = "split") -> float:
    """A fixed pseudo-random number 0..1 for a domain, the same on every run."""
    return int(hashlib.sha256(f"{salt}:{domain}".encode()).hexdigest()[:8], 16) / 2**32


def load_sources() -> pd.DataFrame:
    with zipfile.ZipFile(RAW / "phiusiil.zip") as z:
        d = pd.read_csv(z.open(z.namelist()[0]), usecols=["URL", "label"], encoding="utf-8-sig")
    rows = [(u, 1 - y, "phiusiil") for u, y in zip(d.URL, d.label)]        # 1 = phishing from here on
    rows += [(u.strip(), 1, "phishing_database") for u in open(RAW / "phishing-links-ACTIVE.txt", errors="replace") if u.strip()]
    with gzip.open(RAW / "commoncrawl_urls.txt.gz", "rt", errors="replace") as f:
        crawl = [u.strip() for u in f]
    random.Random(1).shuffle(crawl)
    # Login pages first, so the model sees plenty of genuine ones.
    crawl.sort(key=lambda u: not LOGIN.search(u.split("?")[0]))
    rows += [(u, 0, "commoncrawl") for u in crawl[:300_000]]
    recent = pd.read_csv(RAW / "phishtank.csv.gz")
    recent = recent[recent.verified.eq("yes")]
    when = pd.to_datetime(recent.submission_time, utc=True)
    recent = recent[when > when.max() - pd.Timedelta(days=RECENT_DAYS)]
    rows += [(u, 1, "phishtank_recent") for u in recent.url]
    login = pd.read_csv(RAW / "genuine_login_pages.csv")
    rows += [(u, 0, f"login_{g}") for u, g in zip(login.url, login.group)]
    return pd.DataFrame(rows, columns=["url", "label", "source"]).drop_duplicates("url")


def main() -> None:
    WORK.mkdir(parents=True, exist_ok=True)
    df = load_sources().reset_index(drop=True)
    chunks = [df.url.iloc[i:i + 4000].tolist() for i in range(0, len(df), 4000)]
    with ProcessPoolExecutor(4) as pool:
        parsed = [r for part in pool.map(read, chunks) for r in part]
    ok = [r is not None for r in parsed]
    df, parsed = df[ok].reset_index(drop=True), [r for r in parsed if r is not None]
    df["domain"], df["path"], df["shared"] = zip(*[(r[0], r[1], r[2]) for r in parsed])
    X = np.array([r[3] for r in parsed], dtype=np.float32)

    # Crawl pages count as genuine unless the domain is on a phishing list. That
    # includes blogs on free hosting: without them, the model would learn that
    # free hosting always means phishing. Most are small businesses, which matter: a checker that
    # only knows famous sites calls everybody else suspicious. A few bad sites
    # will slip in, so the figures below are slightly pessimistic.
    with zipfile.ZipFile(RAW / "tranco.zip") as z:
        rank = {line.split(",")[1]: int(line.split(",")[0]) for line in z.read("top-1m.csv").decode().split()}
    keep = pd.Series(True, index=df.index)
    # A "genuine" address on a domain that is also on a phishing list is not trusted.
    listed = {x.strip().lower() for x in open(RAW / "phishing-domains-ACTIVE.txt", errors="replace")}
    keep &= ~((df.label == 0) & df.domain.isin(listed) & df.source.isin(["phiusiil", "commoncrawl"]))

    recent = df.source.eq("phishtank_recent") | df.source.str.startswith("login_")
    held_out = set(df.domain[recent])
    keep &= recent | ~df.domain.isin(held_out)

    order = np.random.default_rng(3).permutation(len(df))
    seen: dict[tuple, int] = defaultdict(int)
    capped = np.zeros(len(df), bool)
    limit = {"commoncrawl": PER_DOMAIN, "phiusiil": PER_DOMAIN, "phishing_database": PER_DOMAIN, "phishtank_recent": 3}
    for i in order:
        if keep.iat[i]:
            key = (df.domain.iat[i], df.source.iat[i])
            if seen[key] < limit.get(df.source.iat[i], 15):
                seen[key] += 1
                capped[i] = True
    df["split"] = ""
    main_part = capped & ~recent.values
    where = df.domain.map(bucket)
    df.loc[main_part, "split"] = np.select([where < .7, where < .85], ["train", "val"], "test")[main_part]

    # Same share of addresses with a path on both sides, in every split.
    rng = np.random.default_rng(5)
    for part in ("train", "val", "test"):
        inside = df.split.eq(part)
        share = df.path[inside & df.label.eq(1)].mean()
        with_path = df.index[inside & df.label.eq(0) & df.path]
        bare = df.index[inside & df.label.eq(0) & ~df.path]
        want_bare = int(len(with_path) * (1 - share) / share)
        if want_bare <= len(bare):
            drop = rng.choice(bare, len(bare) - want_bare, replace=False)
        else:
            drop = rng.choice(with_path, len(with_path) - int(len(bare) * share / (1 - share)), replace=False)
        df.loc[drop, "split"] = ""

    df.loc[capped & df.source.eq("phishtank_recent").values, "split"] = "recent_test"
    login = capped & df.source.str.startswith("login_").values
    df.loc[login, "split"] = np.where(where[login] < .5, "login_val", "login_test")

    used = df.split.ne("")
    out = df[used].reset_index(drop=True)
    np.savez_compressed(WORK / "url_features.npz", X=X[used.values])
    out.drop(columns=["shared"]).to_csv(WORK / "urls.csv.gz", index=False, quoting=csv.QUOTE_MINIMAL)

    # Well-known sites, used at scan time to avoid false alarms.
    popular = [d for d, r in sorted(rank.items(), key=lambda x: x[1]) if r <= 60_000 and d not in listed][:50_000]
    Path("data/popular.txt").write_text("\n".join(sorted(popular)) + "\n")

    table = out.groupby(["split", "source"]).agg(rows=("url", "size"), domains=("domain", "nunique"), path_share=("path", "mean"))
    print(table.round(3).to_string())
    groups = {s: set(out.domain[out.split.eq(s)]) for s in out.split.unique()}
    overlap = {f"{a}/{b}": len(groups[a] & groups[b]) for a in groups for b in groups if a < b}
    print("domains shared between splits:", {k: v for k, v in overlap.items() if v} or "none")
    (WORK / "url_summary.json").write_text(json.dumps({
        "rows": table.reset_index().to_dict("records"), "recent_days": RECENT_DAYS,
        "recent_newest": str(pd.read_csv(RAW / "phishtank.csv.gz", usecols=["submission_time"]).submission_time.max())}, default=float, indent=1))


if __name__ == "__main__":
    main()
