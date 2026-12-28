"""Turn a parsed URL into numbers. Used for training and for live scans, so the
model always sees the same thing in both places.

Deliberately left out: "https" and "www". In the main training set every
genuine address has both, so a model would learn that instead of phishing.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from functools import lru_cache
from pathlib import Path

from publicsuffixlist import PublicSuffixList

from .urltools import ParsedURL

DATA = Path(__file__).resolve().parents[2] / "data"

HOST_WORDS = ("login", "logon", "signin", "verify", "verif", "secure", "account", "update", "confirm", "support",
              "service", "wallet", "bank", "banking", "auth", "unlock", "suspend", "recover", "billing", "refund",
              "kyc", "reward", "gift", "prize", "bonus", "claim", "free", "alert", "customer", "helpdesk", "password",
              "webmail", "mail", "portal", "parcel", "delivery", "track", "customs", "invoice", "airdrop", "token")
PATH_WORDS = ("login", "logon", "signin", "verify", "verif", "secure", "update", "confirm", "webscr", "password",
              "kyc", "unlock", "suspend", "recover", "billing", "refund", "otp", "wallet", "claim", "reward")
# Endings with a high share of phishing in our training data (see ml/evaluate).
CHEAP_ENDINGS = {"xyz", "top", "icu", "click", "shop", "online", "site", "live", "buzz", "cfd", "sbs", "cyou", "rest",
                 "vip", "club", "fun", "lol", "bond", "tk", "ml", "ga", "cf", "gq", "space", "website", "store",
                 "pw", "cc", "life", "work", "monster", "quest", "link", "info", "biz", "help", "support", "dev", "app"}
FILE_ENDINGS = re.compile(r"\.(php|html?|aspx?|jsp|cgi|exe|apk|zip|scr|js)$", re.I)

FEATURES = ["host_length", "domain_length", "subdomains", "longest_label", "host_hyphens", "host_digits",
            "host_digit_share", "host_entropy", "host_randomness", "host_words", "path_length", "path_depth",
            "path_digits", "path_entropy", "path_words", "query_length", "query_parts", "encoded_share",
            "file_ending", "double_slash", "at_sign", "ip_host", "odd_port", "punycode", "cheap_ending",
            "country_ending", "shared_host"]


def entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


@lru_cache(maxsize=1)
def _icann() -> PublicSuffixList:
    return PublicSuffixList(only_icann=True, accept_unknown=True)


def owner_domain(url: ParsedURL) -> str:
    """The domain somebody bought. For me.github.io that is github.io."""
    return "" if url.is_ip else (_icann().privatesuffix(url.host) or url.host)


def on_shared_host(url: ParsedURL) -> bool:
    """Free site builders and app hosts, where anyone can open a sub-address."""
    return not url.is_ip and owner_domain(url) != url.registered_domain


COMMON_PAIRS = {a + b for a, b in (p.split("-") for p in (
    "t-h h-e i-n e-r a-n r-e o-n a-t e-n n-d t-i e-s o-r t-e o-f e-d i-s i-t a-l a-r s-t t-o n-t n-g s-e h-a a-s o-u "
    "i-o l-e v-e c-o m-e d-e h-i r-i r-o i-c n-e e-a r-a c-e l-i c-h l-l b-e m-a s-i o-m u-r c-a e-l t-a l-a n-s d-i "
    "f-o h-o p-e e-c p-r n-o c-t u-s a-c o-t i-l t-r l-y n-c e-t u-t s-s s-o r-s u-n l-o w-a g-e i-e w-h e-e w-i e-m "
    "a-d o-l r-t p-o w-e n-a u-l n-i t-s m-o o-w p-a i-m m-i a-i s-h i-r s-u i-d o-s i-v i-a a-m f-i c-i v-i p-l i-g "
    "t-u e-v l-d r-y m-p f-e b-l a-b g-h t-y o-p w-o s-a a-y e-x k-e u-i g-r a-g b-o a-p a-v g-a s-p c-k b-a u-b k-i "
    "o-o d-a j-a y-a b-u s-c d-o g-o z-a o-k a-k f-r c-r d-r c-l f-l g-u h-u j-o k-a l-u m-u n-u p-u r-u y-o t-t p-p"
).split())}


def randomness(label: str) -> float:
    """Share of neighbouring letters that are unusual in real words."""
    letters = re.sub(r"[^a-z0-9]", "", label)
    if len(letters) < 5:
        return 0.0
    pairs = [letters[i:i + 2] for i in range(len(letters) - 1)]
    return sum(p not in COMMON_PAIRS for p in pairs) / len(pairs)


def words_in(text: str, words) -> int:
    return sum(w in text for w in words)


def features(url: ParsedURL) -> list[float]:
    host = re.sub(r"^www\d*\.", "", url.host)
    name = "" if url.is_ip else url.registered_domain[: -len(url.suffix) - 1] if url.suffix else url.registered_domain
    front = re.sub(r"^www\d*\.?", "", url.subdomain)
    letters = re.sub(r"[.]", "", host)
    digits = sum(c.isdigit() for c in letters)
    path, query = url.path.rstrip("/"), url.query
    rest = path + query
    last = url.suffix.rsplit(".", 1)[-1]
    labels = host.split(".")
    return [
        len(host), len(name), len(front.split(".")) if front else 0, max(map(len, labels)), host.count("-"),
        digits, digits / max(1, len(letters)), entropy(letters),
        max(randomness(name), *(randomness(p) for p in front.split("."))) if not url.is_ip else 0.0,
        words_in(host, HOST_WORDS), min(len(path), 300), min(path.count("/"), 12),
        min(sum(c.isdigit() for c in path), 60), entropy(path), words_in(path.lower(), PATH_WORDS),
        min(len(query), 400), min(query.count("&") + bool(query), 15),
        (3 * len(re.findall(r"%[0-9a-fA-F]{2}", rest)) / len(rest)) if rest else 0.0,
        float(bool(FILE_ENDINGS.search(path))), float("//" in path), float(url.has_userinfo), float(url.is_ip),
        float(url.port is not None), float("xn--" in url.host), float(last in CHEAP_ENDINGS),
        float(len(last) == 2 and last not in CHEAP_ENDINGS), float(on_shared_host(url)),
    ]
