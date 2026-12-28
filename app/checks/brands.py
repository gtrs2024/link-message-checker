"""Check 2, first half: is this address pretending to be a known brand?"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from functools import lru_cache

import yaml

from .finding import FOUND, Finding
from .url_features import DATA, on_shared_host, owner_domain
from .urltools import ParsedURL, defang_host


@dataclass(frozen=True)
class Brand:
    name: str
    group: str
    names: tuple[str, ...]
    official: frozenset[str]
    known: frozenset[str]
    main: str                # the first official domain in the file, or "" if none was confirmed


@lru_cache(maxsize=1)
def _file() -> dict:
    return yaml.safe_load((DATA / "brands.yaml").read_text(encoding="utf-8"))


@lru_cache(maxsize=1)
def brands() -> tuple[Brand, ...]:
    return tuple(Brand(b["name"], b["group"], tuple(b["names"]), frozenset(b["official"]), frozenset(b.get("known") or []),
                       (b["official"] or [""])[0])
                 for b in _file()["brands"])


@lru_cache(maxsize=1)
def _owners() -> dict[str, tuple[Brand, bool]]:
    return {d: (b, d in b.official) for b in brands() for d in b.official | b.known}


def official_domains() -> frozenset[str]:
    return frozenset(_owners())


def owner(url: ParsedURL) -> Brand | None:
    """The brand that owns this domain (verified or believed), if any."""
    hit = _owners().get(url.registered_domain) or _owners().get(owner_domain(url))
    return hit[0] if hit and not on_shared_host(url) else None


def is_official(url: ParsedURL) -> bool:
    hit = _owners().get(url.registered_domain)
    return bool(hit and hit[1])


def restricted_ending(url: ParsedURL) -> bool:
    """Endings such as .bank.in and .gov.in, which only checked organisations can get."""
    return any(url.suffix == e or url.suffix.endswith("." + e) for e in _file()["restricted_endings"])


# Letters and digits that look alike. Applied to both sides before comparing.
LOOKALIKE = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g", "$": "s", "|": "l",
    # Cyrillic and Greek letters that look like Latin ones
    "а": "a", "в": "b", "с": "c", "ԁ": "d", "е": "e", "ғ": "f", "һ": "h", "і": "i", "ј": "j", "к": "k", "ӏ": "l",
    "м": "m", "н": "h", "о": "o", "р": "p", "ԛ": "q", "г": "r", "ѕ": "s", "т": "t", "ц": "u", "ѵ": "v", "ԝ": "w",
    "х": "x", "у": "y", "ᴢ": "z", "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w", "ı": "i", "ł": "l", "ø": "o", "đ": "d", "ħ": "h", "ŋ": "n",
    "ɡ": "g", "ɑ": "a", "ʏ": "y", "ɴ": "n",
})
PAIRS = (("rn", "m"), ("vv", "w"), ("cl", "d"))


def skeleton(text: str) -> str:
    """Reduce text to how it looks: PАYTМ, paytrn and p4ytm all become "paytm"."""
    text = unicodedata.normalize("NFKD", text.lower())
    text = "".join(c for c in text if not unicodedata.combining(c)).translate(LOOKALIKE)
    text = re.sub(r"[^a-z]", "", text)
    for pair, looks_like in PAIRS:
        text = text.replace(pair, looks_like)
    return text.replace("i", "l")                               # i, l and 1 look the same


def edit_distance(a: str, b: str, limit: int = 2) -> int:
    """Changes needed to turn a into b. Swapping two neighbours counts as one."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    before, row = None, list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        previous, before2, row = row, before, [i] + [0] * len(b)
        for j, y in enumerate(b, 1):
            row[j] = min(previous[j] + 1, row[j - 1] + 1, previous[j - 1] + (x != y))
            if before2 and i > 1 and j > 1 and x == b[j - 2] and a[i - 2] == y:
                row[j] = min(row[j], before2[j - 2] + 1)
        before = previous
        if min(row) > limit:
            return limit + 1
    return row[-1]


def _words(text: str) -> list[str]:
    return [w for w in re.split(r"[^a-z0-9]+", text.lower()) if w]


def _inside(name: str, text: str) -> bool:
    """Short names must be a whole word; long ones may be joined to other words."""
    return name in _words(text) if len(name) < 6 else name in re.sub(r"[^a-z0-9]", "", text.lower())


def check_brands(url: ParsedURL) -> list[Finding]:
    """The strongest brand sign, or nothing."""
    if url.is_ip:
        hits = [b for b in brands() if any(_inside(n, url.path) for n in b.names)]
        return [_found("brand_in_path", 0.6, hits[0], url)] if hits else []
    if owner(url) or restricted_ending(url):
        return []

    own = owner_domain(url)
    shared = on_shared_host(url)
    label = url.registered_domain[: -len(url.suffix) - 1] if url.suffix else url.registered_domain
    shown = url.host_unicode.split(".")[-(url.registered_domain.count(".") + 1)]
    fancy = not shown.isascii() or shown != label

    best: Finding | None = None

    def keep(f: Finding):
        nonlocal best
        if best is None or f.weight > best.weight:
            best = f

    for brand in brands():
        for name in brand.names:
            if skeleton(shown) == skeleton(name) and (shown != name):
                keep(_found("brand_lookalike", 0.95 if fancy else 0.9, brand, url))
            elif label == name:
                # The right name with a different ending, e.g. hdfcbank.top
                keep(_found("brand_other_ending", 0.8, brand, url))
            elif _inside(name, label):
                keep(_found("brand_in_domain", 0.75, brand, url))
            elif len(name) >= 5 and any(
                    abs(len(w) - len(name)) <= 1 and w != name and w[0] == name[0]
                    and edit_distance(w, name, 1) == 1 for w in {label, *_words(label)}):
                keep(_found("brand_typo", 0.7, brand, url))
            if url.subdomain and _inside(name, url.subdomain) and not shared:
                keep(_found("brand_in_subdomain", 0.85, brand, url))
            if url.path and _inside(name, url.path):
                domainlike = re.search(rf"{re.escape(name)}\.(com|in|co|net|org)\b", url.path.lower())
                keep(_found("brand_in_path", 0.55 if domainlike or shared else 0.2, brand, url))
    if best and own in _owners():
        best.weight = min(best.weight, 0.3)
    return [best] if best else []


def _found(code: str, weight: float, brand: Brand, url: ParsedURL) -> Finding:
    return Finding("brand", code, FOUND, weight, {
        "brand": brand.name, "domain": defang_host(url.registered_domain or url.host),
        "official": defang_host(brand.main)})
