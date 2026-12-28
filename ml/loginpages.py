"""Collect addresses of genuine login and account pages for testing.

Looks up well-known sites in Common Crawl's static index files (lists of page
addresses) by binary search, so only small pieces are read. The sites
themselves are not contacted.

Run:  python -m ml.loginpages
"""
from __future__ import annotations

import csv
import json
import re
import sys
import zlib
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

import yaml

from .commoncrawl import BASE, get
from .download import RAW

OUT = RAW / "genuine_login_pages.csv"
CLUSTER = BASE + "cluster.idx"          # sorted list: first key of each block -> file, offset, length
STEP = 4096
LOGIN = re.compile(r"(login|signin|sign-in|logon|netbanking|/account(?=/|$)|/auth|register|forgot|password)(?!.*\.(pdf|jpe?g|png|css|js|xml)$)", re.I)

COLLEGES = """iitb.ac.in iitd.ac.in iitm.ac.in iitk.ac.in iitkgp.ac.in iitr.ac.in iitg.ac.in iith.ac.in iisc.ac.in
du.ac.in jnu.ac.in unipune.ac.in mu.ac.in vtu.ac.in ignou.ac.in bits-pilani.ac.in vit.ac.in srmist.edu.in amity.edu
manipal.edu nptel.ac.in nta.ac.in bhu.ac.in amu.ac.in annauniv.edu nitt.edu nitk.ac.in iiit.ac.in iiitd.ac.in
osmania.ac.in caluniv.ac.in jadavpuruniversity.in christuniversity.in lpu.in chitkara.edu.in kiit.ac.in
thapar.edu symbiosis.ac.in swayam.gov.in""".split()
SHOPS = """nykaa.com ajio.com tatacliq.com snapdeal.com bigbasket.com jiomart.com croma.com reliancedigital.in
lenskart.com firstcry.com pepperfry.com decathlon.in pharmeasy.in 1mg.com apollopharmacy.in bookmyshow.com redbus.in
goibibo.com cleartrip.com ixigo.com indiamart.com shopclues.com limeroad.com bewakoof.com boat-lifestyle.com
mamaearth.in fabindia.com titan.co.in tanishq.co.in shoppersstop.com westside.com vijaysales.com""".split()


def sites() -> list[tuple[str, str]]:
    out = []
    for brand in yaml.safe_load(open("data/brands.yaml", encoding="utf-8"))["brands"]:
        out += [(d, brand["group"]) for d in brand["official"]]
    return out + [(d, "college") for d in COLLEGES] + [(d, "shop") for d in SHOPS]


@lru_cache(maxsize=4096)
def read_at(offset: int) -> bytes:
    return get(CLUSTER, offset, STEP)[0]


@lru_cache(maxsize=1)
def cluster_size() -> int:
    return get(CLUSTER, 0, 1)[1]


def find_block(key: str) -> tuple[str, int, int] | None:
    """The block of the index that would contain `key`."""
    low, high = 0, cluster_size() // STEP
    while low < high:                                   # last piece whose first full line is <= key
        mid = (low + high + 1) // 2
        lines = read_at(mid * STEP).split(b"\n")
        first = lines[1].decode("utf-8", "replace") if len(lines) > 1 else "~"
        low, high = (mid, high) if first <= key else (low, mid - 1)
    text = read_at(low * STEP) + read_at((low + 1) * STEP)
    lines = text.split(b"\n")[0 if low == 0 else 1:-1]
    best = None
    for line in lines:
        parts = line.decode("utf-8", "replace").split("\t")
        if len(parts) < 4 or parts[0] > key:
            break
        best = (parts[1], int(parts[2]), int(parts[3]))
    return best


def ask(job: tuple[str, str]) -> list[tuple[str, str, str]]:
    domain, group = job
    surt = ",".join(reversed(domain.split(".")))
    keys = [f"{surt})/login", f"{surt})/account", f"{surt},login", f"{surt},accounts", f"{surt},auth", f"{surt},netbanking"]
    try:
        blocks = list(dict.fromkeys(b for b in map(find_block, keys) if b))[:4]
        rows = []
        for name, offset, length in blocks:
            text = zlib.decompressobj(31).decompress(get(BASE + name, offset, length)[0]).decode("utf-8", "replace")
            for line in text.splitlines():
                if line.startswith((surt + ")", surt + ",")):
                    row = json.loads(line[line.index('{"url"'):])
                    if row.get("status") == "200" and LOGIN.search(row["url"].split("?")[0]):
                        rows.append((row["url"], domain, group))
        return rows
    except Exception as exc:
        print(f"{domain}: {type(exc).__name__}", flush=True)
        return []


def main() -> None:
    # Name some sites to fetch only those and add them to the file.
    only = set(sys.argv[1:])
    jobs, seen, taken = [j for j in sites() if not only or j[0] in only], set(), {}
    with ThreadPoolExecutor(12) as pool, OUT.open("a" if only else "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if not only:
            w.writerow(["url", "site", "group"])
        for rows in pool.map(ask, jobs):
            for url, site, group in rows:
                key = url.split("?")[0].rstrip("/").lower()
                taken[site] = taken.get(site, 0) + (key not in seen)
                if key not in seen and taken[site] <= 15:
                    seen.add(key)
                    w.writerow([url, site, group])
    print(f"{len(seen)} login-type pages; {len(taken)} of {len(jobs)} sites had some")


if __name__ == "__main__":
    main()
