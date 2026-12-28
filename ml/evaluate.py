"""Measure everything on TEST data that training and tuning never used.

Writes models/metrics.json. The About page shows these figures and no others.

Run:  python -m ml.evaluate
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
from pathlib import Path

import numpy as np
import pandas as pd

from app.checks.brands import is_official
from app.checks.email_check import check_words, model_probability, score_email
from app.checks.urltools import parse

from .scoring import probabilities, scores
from .train import email_pipeline

WORK, RAW, MODELS = Path("data/work"), Path("data/raw"), Path("models")


def interval(hits: int, n: int) -> list[float]:
    """95% Wilson interval: how far off the figure could be by chance."""
    if n == 0:
        return [0.0, 1.0]
    z, p = 1.96, hits / n
    middle, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round(max(0.0, (middle - half) / (1 + z * z / n)), 4), round((middle + half) / (1 + z * z / n), 4)]


def table(y, s, cut: int = 31) -> dict:
    y, flagged = np.asarray(y), np.asarray(s) >= cut
    tp, fn = int((flagged & (y == 1)).sum()), int((~flagged & (y == 1)).sum())
    fp, tn = int((flagged & (y == 0)).sum()), int((~flagged & (y == 0)).sum())
    return {"cut": cut, "true_positive": tp, "false_negative": fn, "false_positive": fp, "true_negative": tn,
            "precision": round(tp / max(1, tp + fp), 4), "recall": round(tp / max(1, tp + fn), 4),
            "false_positive_rate": round(fp / max(1, fp + tn), 4),
            "recall_interval": interval(tp, tp + fn), "false_positive_interval": interval(fp, fp + tn)}


def share(s, cut: int = 31) -> dict:
    hits, n = int((np.asarray(s) >= cut).sum()), len(s)
    return {"flagged": hits, "total": n, "rate": round(hits / max(1, n), 4), "interval": interval(hits, n)}


def links() -> dict:
    df = pd.read_csv(WORK / "urls.csv.gz", low_memory=False)
    X = np.load(WORK / "url_features.npz")["X"]
    pick = df.split.isin(["test", "login_test", "recent_test"]).values
    df, X = df[pick].reset_index(drop=True), X[pick]
    df["s"] = scores(df.url.tolist(), probabilities(X))
    test, login, recent = (df[df.split.eq(x)] for x in ("test", "login_test", "recent_test"))
    official = np.array([is_official(parse(u)) for u in login.url])
    return {
        "test": table(test.label, test.s), "test_high": table(test.label, test.s, 61),
        "test_by_source": {k: share(g.s) for k, g in test.groupby("source")},
        "genuine_with_path": share(test.s[(test.label == 0) & test.path]),
        "genuine_homepages": share(test.s[(test.label == 0) & ~test.path]),
        "login_pages": share(login.s) | {"sites": int(login.domain.nunique())},
        "login_pages_high": share(login.s, 61),
        "login_by_group": {k.removeprefix("login_"): share(g.s) | {"sites": int(g.domain.nunique())} for k, g in login.groupby("source")},
        "login_not_on_brand_list": share(login.s[~official]),
        "recent_phishing": share(recent.s), "recent_phishing_high": share(recent.s, 61),
    }


def score_mail(texts) -> np.ndarray:
    return np.array([int(70 * score_email(model_probability(t), check_words(t)) + 0.5) for t in texts])


def emails() -> dict:
    df = pd.read_csv(WORK / "emails.csv.gz")
    test = df[df.split.eq("test")]
    s = score_mail(test.raw)
    out = {"test": table(test.label, s), "test_high": table(test.label, s, 61),
           "by_source": {k: share(s[(test.source == k).values]) for k in test.source.unique()}}

    # A harder test: train without one source of normal mail, then try that source.
    train, words = df[df.split.eq("train")], json.loads((WORK / "email_words.json").read_text())
    c = json.loads((MODELS / "training.json").read_text())["email"]["chosen"]["C"]
    limit = json.loads((MODELS / "risk.json").read_text())["points"]["email"][0]
    out["unseen_source"] = {}
    for source in ("enron", "spamassassin"):
        rest = train[train.source != source]
        p = email_pipeline(words, c).fit(rest.text, rest.label).predict_proba(df.text[df.source.eq(source) & df.split.eq("test")])[:, 1]
        out["unseen_source"][source] = share(p * 100, int(limit * 100))
    return out


def messages() -> dict:
    """Hindi and Indian English text messages. Not emails: see ml/hindi_sms.py."""
    path = RAW / "indian_sms.csv"
    if not path.exists():
        return {}
    df = pd.read_csv(path)
    df = df[~df.text.astype(str).str.startswith("sha256:")]
    # Half of this set was used to decide that short messages need rules only,
    # so only the other half is measured.
    df = df[df.idx.astype(str).map(lambda x: int(hashlib.sha256(x.encode()).hexdigest(), 16) % 2 == 1)]
    out = {}
    for lang in ("hi", "en_in"):
        d = df[df.language.eq(lang)]
        if lang == "hi":         # the live check uses word rules only for Hindi
            s = np.array([int(70 * score_email(None, check_words(t)) + 0.5) for t in d.text.astype(str)])
        else:
            s = score_mail(d.text.astype(str))
        out[lang] = table(d.label_cleaned, s) | {"phishing": int(d.label_cleaned.sum()), "total": len(d)}
    return out


def main() -> None:
    summary = json.loads((WORK / "url_summary.json").read_text())
    training = json.loads((MODELS / "training.json").read_text())
    result = {"version": training["version"], "measured": dt.date.today().isoformat(), "recent_days": summary["recent_days"],
              "recent_newest": summary["recent_newest"][:10], "train_links": training["url"]["train_rows"],
              "train_emails": training["email"]["train_rows"], "links": links(), "emails": emails(), "messages": messages()}
    (MODELS / "metrics.json").write_text(json.dumps(result, indent=1))
    for part in ("links", "emails", "messages"):
        for k, v in result[part].items():
            print(part, k, json.dumps(v))


if __name__ == "__main__":
    main()
