"""Stretch a model's raw value so that the score bands mean something.

ml/tune.py finds two points for each model on validation data:
  low   the raw value that about 1 in 100 genuine items reach   -> score 31 (Suspicious)
  high  the raw value that about 1 in 500 genuine items reach   -> score 61 (High risk)
Values between the points are spaced evenly. The order never changes: a higher
raw value always gives a higher (or equal) score.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

RISK_FILE = Path(__file__).resolve().parents[2] / "models" / "risk.json"
WEIGHTS = {"url": 0.9, "email": 0.7}


@lru_cache(maxsize=1)
def points() -> dict:
    return json.loads(RISK_FILE.read_text())["points"] if RISK_FILE.exists() else {}


def stretch(kind: str, value: float, low_high: tuple[float, float] | None = None) -> float:
    pair = low_high or points().get(kind)
    if not pair:
        return value
    low, high = pair
    a, b = 0.31 / WEIGHTS[kind], 0.61 / WEIGHTS[kind]
    if value < low:
        return a * value / low
    if value < high:
        return a + (b - a) * (value - low) / (high - low)
    return b + (1 - b) * (value - high) / max(1e-6, 1 - high)
