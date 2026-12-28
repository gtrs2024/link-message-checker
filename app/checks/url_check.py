"""Check 1: the address itself. A trained model gives a probability, and
readable rules explain it."""
from __future__ import annotations

import re
import warnings
from functools import lru_cache
from pathlib import Path

import joblib

from .calibration import stretch
from .finding import CLEAR, FAILED, FOUND, Finding, combine
from .url_features import (CHEAP_ENDINGS, DATA, HOST_WORDS, PATH_WORDS, entropy, features, on_shared_host,
                           owner_domain, randomness)
from .urltools import ParsedURL

MODELS = Path(__file__).resolve().parents[2] / "models"


@lru_cache(maxsize=1)
def load_model():
    """The model file is ours, made by ml/train.py. Never load one from elsewhere."""
    path = MODELS / "url_model.joblib"
    if not path.exists():
        return None
    model = joblib.load(path)
    model["forest"].n_jobs = 1
    return model


@lru_cache(maxsize=1)
def shorteners() -> frozenset[str]:
    lines = (DATA / "shorteners.txt").read_text(encoding="utf-8").splitlines()
    return frozenset(x.strip() for x in lines if x.strip() and not x.startswith("#"))


@lru_cache(maxsize=1)
def popular_domains() -> frozenset[str]:
    path = DATA / "popular.txt"
    return frozenset(path.read_text().split()) if path.exists() else frozenset()


def is_shortener(url: ParsedURL) -> bool:
    return url.registered_domain in shorteners() or owner_domain(url) in shorteners()


def is_popular(url: ParsedURL) -> bool:
    """A widely visited site. Free hosting is excluded: anyone can publish there."""
    return bool(url.registered_domain) and not on_shared_host(url) and url.registered_domain in popular_domains()


def distinct(words: list[str]) -> list[str]:
    """Up to 3 words, leaving out any that are part of a longer one ("verif" in "verify")."""
    return [w for w in words if not any(w != other and w in other for other in words)][:3]


def rules(url: ParsedURL) -> list[Finding]:
    """Signs a person can check with their own eyes."""
    out: list[Finding] = []

    def add(code: str, weight: float, **params):
        out.append(Finding("address", code, FOUND, weight, params))

    host, path = re.sub(r"^www\d*\.", "", url.host), url.path.lower()
    name = url.registered_domain[: -len(url.suffix) - 1] if url.suffix else ""
    if url.has_userinfo:
        add("at_sign", 0.6)
    if url.is_ip:
        add("ip_host", 0.6)
    if url.hidden_characters:
        add("hidden_characters", 0.5)
    if is_shortener(url):
        add("shortener", 0.35)
    if url.port is not None:
        add("odd_port", 0.25, port=url.port)
    if "xn--" in url.host:
        add("punycode", 0.3)
    depth = url.subdomain.removeprefix("www").strip(".").count(".") + 1 if url.subdomain not in ("", "www") else 0
    if depth >= 3:
        add("many_subdomains", 0.3, count=depth)
    if host.count("-") >= 3:
        add("many_hyphens", 0.25, count=host.count("-"))
    if len(host) > 45:
        add("long_host", 0.2, count=len(host))
    if name and sum(c.isdigit() for c in name) >= 4:
        add("many_digits", 0.15)
    longest = max(name.split("-"), key=len)            # "sbi-kyc-update" is words, not noise
    if len(longest) >= 9 and randomness(longest) > 0.62 and entropy(longest) > 2.8:
        add("random_name", 0.25)
    host_words = [w for w in HOST_WORDS if w in host and len(w) > 4]
    if host_words and not is_popular(url):
        add("words_in_host", 0.3, words=", ".join(distinct(host_words)))
    path_words = [w for w in PATH_WORDS if w in path]
    if path_words and not is_popular(url):
        add("words_in_path", 0.1, words=", ".join(distinct(path_words)))
    if len(re.findall(r"%[0-9a-f]{2}", (url.path + url.query).lower())) >= 8 and url.path.count("%") >= 5:
        add("heavy_encoding", 0.2)
    if len(url.original) > 200:
        add("long_url", 0.1, count=len(url.original))
    if url.suffix.rsplit(".", 1)[-1] in CHEAP_ENDINGS:
        add("cheap_ending", 0.12, ending="." + url.suffix)
    if on_shared_host(url):
        add("shared_host", 0.15, host=owner_domain(url).replace(".", "[.]"))
    return out


def model_probability(url: ParsedURL) -> float | None:
    model = load_model()
    if model is None:
        return None
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return float(model["forest"].predict_proba([features(url)])[0][1])


def check_address(url: ParsedURL, official: bool = False) -> tuple[float | None, list[Finding]]:
    """Returns (value 0..1, findings). `official` means a verified brand domain."""
    found = rules(url)
    p = model_probability(url)
    if p is None:
        return combine(f.weight for f in found) or None, found + [Finding("address", "model_missing", FAILED)]
    value = score_address(url, p, found, official)
    if not official:
        level = stretch("url", p)
        if level >= 0.34:                       # enough on its own to reach "Suspicious"
            strong = level >= 0.67
            found.insert(0, Finding("address", "model_high" if strong else "model_medium", FOUND, 0.6 if strong else 0.35))
    if not found:
        found.append(Finding("address", "address_clear", CLEAR))
    return value, found


def score_address(url: ParsedURL, p: float, found: list[Finding], official: bool, points=None) -> float:
    """Blend the model with the rules.

    The model leads. Rules can raise the value but only gently, because many of
    them already feed the model. Well-known sites are damped: their long login
    addresses look odd to a model that only sees spelling.
    """
    hard = combine(f.weight for f in found if f.code in {"at_sign", "ip_host", "hidden_characters", "odd_port"})
    soft = combine(f.weight for f in found if f.code not in {"at_sign", "ip_host", "hidden_characters", "odd_port"})
    value = stretch("url", max(p, 0.55 * p + 0.45 * soft), points)
    if official:
        value *= 0.15
    elif is_popular(url) and not is_shortener(url):
        value *= 0.4
    return round(combine([value, hard]), 4)
