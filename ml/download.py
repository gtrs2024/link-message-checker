"""Download the public datasets into data/raw/ (never committed to git).

Run:  python -m ml.download            (everything)
      python -m ml.download tranco     (one source)
      python -m ml.download --again    (fresh copies; add a name for just one)

Only the fixed addresses below are contacted. Links found *inside* the
datasets are treated as plain text and are never opened.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import ssl
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

RAW = Path("data/raw")
ZENODO = "https://zenodo.org/api/records/8339691/files/{}/content"
SOURCES = {
    "phiusiil": ("phiusiil.zip", "https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip"),
    "nazario": ("Nazario.csv", ZENODO.format("Nazario.csv")),
    "enron": ("Enron.csv", ZENODO.format("Enron.csv")),
    "spamassassin": ("SpamAssasin.csv", ZENODO.format("SpamAssasin.csv")),
    "tranco": ("tranco.zip", "https://tranco-list.eu/top-1m.csv.zip"),
    "phishdb_links": ("phishing-links-ACTIVE.txt", "https://phish.co.za/latest/phishing-links-ACTIVE.txt"),
    "phishdb_domains": ("phishing-domains-ACTIVE.txt", "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"),
    "phishtank": ("phishtank.csv.gz", "https://data.phishtank.com/data/online-valid.csv.gz"),
    "rdap": ("rdap-dns.json", "https://data.iana.org/rdap/dns.json"),
}
HEADERS = {"User-Agent": "phishtank/python-dataset-download"}   # PhishTank asks for this format


def tls() -> ssl.SSLContext:
    """Always verify certificates. Some Python installs ship without a
    certificate bundle, so use certifi's when it is installed."""
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def fetch(name: str) -> str:
    filename, url = SOURCES[name]
    target = RAW / filename
    if target.exists() and "--again" not in sys.argv:
        return f"{name}: already here ({target.stat().st_size / 1e6:.1f} MB)"
    part = target.with_suffix(target.suffix + ".part")
    digest = hashlib.sha256()
    request = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(request, timeout=30, context=tls()) as r, part.open("wb") as f:
        while chunk := r.read(1 << 18):
            digest.update(chunk)
            f.write(chunk)
    part.rename(target)
    size = target.stat().st_size
    (RAW / f"{name}.source.json").write_text(json.dumps({
        "name": name, "url": url, "bytes": size, "sha256": digest.hexdigest(),
        "downloaded": dt.date.today().isoformat()}, indent=1))
    if name == "rdap":
        save_registries(target)
    return f"{name}: {size / 1e6:.1f} MB"


def save_registries(path: Path) -> None:
    """IANA's list of registry servers, one per ending. The site contacts only these."""
    servers = {ending: next(u for u in urls if u.startswith("https://"))
               for endings, urls in json.loads(path.read_text())["services"] if any(u.startswith("https://") for u in urls)
               for ending in endings}
    Path("data/rdap_servers.json").write_text(json.dumps(servers, indent=0, sort_keys=True))


def main() -> None:
    RAW.mkdir(parents=True, exist_ok=True)

    def safe(name: str) -> str:
        try:
            return fetch(name)
        except Exception as exc:  # one failure must not stop the others
            return f"{name}: FAILED {type(exc).__name__}: {exc}"

    with ThreadPoolExecutor(4) as pool:
        lines = []
        for line in pool.map(safe, [a for a in sys.argv[1:] if a != "--again"] or list(SOURCES)):
            print(line, flush=True)
            lines.append(line)
    if any("FAILED" in line for line in lines):
        sys.exit(1)


if __name__ == "__main__":
    main()
