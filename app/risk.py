"""Combine the checks into one score from 0 to 100.

risk = 100 x (1 - (1 - a x URL) x (1 - b x domain) x (1 - c x email))

Each check gives a value from 0 to 1. A check that doesn't apply is left out.
A check that fails is left out too, and marks the result as partial, so a
failure can never look like good news. The bands (31 and 61) are fixed, and
ml/tune.py fits the model values to them using validation data.
"""
from __future__ import annotations

from dataclasses import dataclass

DEFAULTS = {"url": 0.9, "domain": 0.8, "email": 0.7, "suspicious_from": 31, "high_from": 61}
BLOCKLIST_MINIMUM = 95

NONE, SUSPICIOUS, HIGH, UNKNOWN = "none", "suspicious", "high", "unknown"


def settings() -> dict:
    return DEFAULTS


@dataclass(frozen=True)
class Risk:
    score: int
    label: str
    partial: bool


def raw_score(url: float | None, domain: float | None, email: float | None, w: dict | None = None) -> float:
    w = w or settings()
    left = 1.0
    for value, weight in ((url, w["url"]), (domain, w["domain"]), (email, w["email"])):
        if value is not None:
            left *= 1 - weight * min(max(value, 0.0), 1.0)
    return 100 * (1 - left)


def label_for(score: int, w: dict | None = None) -> str:
    w = w or settings()
    return HIGH if score >= w["high_from"] else SUSPICIOUS if score >= w["suspicious_from"] else NONE


def decide(url: float | None = None, domain: float | None = None, email: float | None = None, *,
           listed: bool = False, age_and_lists_failed: bool = False, any_failed: bool = False,
           hidden_destination: bool = False) -> Risk:
    score = int(raw_score(url, domain, email) + 0.5)            # whole number first, then the label
    if listed:
        score = max(score, BLOCKLIST_MINIMUM)
    label = label_for(score)
    nothing_checked = url is None and domain is None and email is None
    # A link shortener hides the real address, so a low score would mean nothing.
    if label == NONE and (age_and_lists_failed or nothing_checked or hidden_destination):
        label = UNKNOWN
    return Risk(score, label, any_failed or age_and_lists_failed)
