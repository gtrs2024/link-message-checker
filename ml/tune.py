"""Fit the model values to the score bands, on VALIDATION data only.

Goal for links: at most 1% of genuine validation addresses, and at most 2% of
genuine login pages, reach 31 (Suspicious). At most 0.3% reach 61 (High risk).
Goal for emails: at most 1% and 0.3%.

Run:  python -m ml.tune
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import numpy as np
import pandas as pd

from app.checks.email_check import check_words, model_probability, score_email

from .scoring import probabilities, scores

WORK, MODELS = Path("data/work"), Path("models")


def rate(s, cut) -> float:
    return round(float((s >= cut).mean()), 4)


def tune_urls() -> tuple[list[float], dict]:
    df = pd.read_csv(WORK / "urls.csv.gz", low_memory=False)
    X = np.load(WORK / "url_features.npz")["X"]
    pick = df.split.isin(["val", "login_val"]).values
    df, X = df[pick].reset_index(drop=True), X[pick]
    p, y, login = probabilities(X), df.label.values, df.split.eq("login_val").values
    good = (y == 0) & ~login
    urls, best, tried = df.url.tolist(), None, []
    for q_low, q_high in ((.975, .997), (.985, .998), (.99, .9985), (.993, .999)):
        points = [round(float(np.quantile(p[good], q)), 4) for q in (q_low, q_high)]
        s = scores(urls, p, points)
        row = {"points": points, "phishing_31": rate(s[y == 1], 31), "phishing_61": rate(s[y == 1], 61),
               "genuine_31": rate(s[good], 31), "genuine_61": rate(s[good], 61), "login_31": rate(s[login], 31)}
        tried.append(row)
        print("url", row, flush=True)
        if row["genuine_31"] <= .01 and row["genuine_61"] <= .003 and row["login_31"] <= .02:
            if best is None or row["phishing_31"] > best["phishing_31"]:
                best = row
    best = best or tried[-1]
    return best["points"], {"chosen": best, "tried": tried}


def tune_emails() -> tuple[list[float], dict]:
    df = pd.read_csv(WORK / "emails.csv.gz")
    df = df[df.split.eq("val")]
    y = df.label.values
    p = [model_probability(t) for t in df.raw]           # None: too short for the model
    known = np.array([a for a, label in zip(p, y) if a is not None and label == 0])
    words = [check_words(t) for t in df.raw]
    best, tried = None, []
    for q_low, q_high in ((.98, .997), (.99, .998), (.995, .999)):
        points = [round(float(np.quantile(known, q)), 4) for q in (q_low, q_high)]
        s = np.floor(70 * np.array([score_email(a, w, points) for a, w in zip(p, words)]) + 0.5)
        row = {"points": points, "phishing_31": rate(s[y == 1], 31), "phishing_61": rate(s[y == 1], 61),
               "genuine_31": rate(s[y == 0], 31), "genuine_61": rate(s[y == 0], 61)}
        tried.append(row)
        print("email", row, flush=True)
        if row["genuine_31"] <= .01 and row["genuine_61"] <= .003 and (best is None or row["phishing_31"] > best["phishing_31"]):
            best = row
    best = best or tried[-1]
    return best["points"], {"chosen": best, "tried": tried}


def main() -> None:
    url_points, url_info = tune_urls()
    email_points, email_info = tune_emails()
    (MODELS / "risk.json").write_text(json.dumps({
        "points": {"url": url_points, "email": email_points}, "tuned": dt.date.today().isoformat(),
        "data": "validation splits only", "url": url_info, "email": email_info}, indent=1))
    print("points", url_points, email_points)


if __name__ == "__main__":
    main()
