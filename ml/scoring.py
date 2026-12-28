"""Score stored URLs exactly as the website does, but without outside lookups."""
from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor

import numpy as np

from app.checks.brands import check_brands, is_official
from app.checks.finding import combine
from app.checks.url_check import load_model, rules, score_address
from app.checks.urltools import BadURL, parse


def _score(job):
    urls, probabilities, points = job
    out = []
    for u, p in zip(urls, probabilities):
        try:
            url = parse(u)
            out.append((score_address(url, float(p), rules(url), is_official(url), points),
                        combine(f.weight for f in check_brands(url))))
        except BadURL:
            out.append((0.0, 0.0))
    return out


def probabilities(X: np.ndarray) -> np.ndarray:
    forest = load_model()["forest"]
    forest.n_jobs = 6
    return forest.predict_proba(X)[:, 1]


def scores(urls: list[str], p: np.ndarray, points=None) -> np.ndarray:
    """0..100, from the address and brand checks only (no age, no blocklists)."""
    size = 2500
    jobs = [(urls[i:i + size], p[i:i + size], points) for i in range(0, len(urls), size)]
    with ProcessPoolExecutor(4) as pool:
        v = np.array([r for part in pool.map(_score, jobs) for r in part])
    return np.floor(100 * (1 - (1 - 0.9 * v[:, 0]) * (1 - 0.8 * v[:, 1])) + 0.5)
