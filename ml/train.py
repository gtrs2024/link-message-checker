"""Train both models. Settings are chosen on the validation split only.

Run:  python -m ml.train
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.pipeline import make_pipeline

from app.checks.url_features import FEATURES

WORK, MODELS = Path("data/work"), Path("models")


def recall_at(y, p, fpr=0.01) -> float:
    """Share of phishing caught when 1% of genuine addresses are flagged."""
    limit = np.quantile(p[y == 0], 1 - fpr)
    return float((p[y == 1] > limit).mean())


def train_urls(version: str) -> dict:
    df = pd.read_csv(WORK / "urls.csv.gz", usecols=["label", "split", "source", "domain"], low_memory=False)
    X = np.load(WORK / "url_features.npz")["X"]
    tr, va = df.split.eq("train").values, df.split.eq("val").values
    y = df.label.values
    # Each source of the same class counts equally, so the bigger one doesn't drown the other.
    weight = np.ones(len(df))
    for label in (0, 1):
        for source, n in df.source[tr & (y == label)].value_counts().items():
            weight[(df.source == source).values & (y == label)] = 1 / n
        inside = tr & (y == label)
        weight[inside] *= 1 / weight[inside].sum()
    tried, best = [], None
    for leaf in (4, 10):
        forest = RandomForestClassifier(n_estimators=100, min_samples_leaf=leaf, max_features=0.35, max_depth=22,
                                        n_jobs=6, random_state=1)
        forest.fit(X[tr], y[tr], sample_weight=weight[tr] * tr.sum())
        p = forest.predict_proba(X[va])[:, 1]
        score = {"min_samples_leaf": leaf, "average_precision": round(float(average_precision_score(y[va], p)), 4),
                 "recall_at_1pct_fpr": round(recall_at(y[va], p), 4)}
        tried.append(score)
        print("url", score, flush=True)
        if best is None or score["average_precision"] > best[0]["average_precision"] + 0.002:
            best = (score, forest)
    joblib.dump({"forest": best[1], "features": FEATURES, "version": version}, MODELS / "url_model.joblib", compress=3)
    ranked = sorted(zip(FEATURES, best[1].feature_importances_.round(4).tolist()), key=lambda x: -x[1])
    return {"chosen": best[0], "tried": tried, "train_rows": int(tr.sum()), "importances": dict(ranked)}


def train_emails(version: str) -> dict:
    df = pd.read_csv(WORK / "emails.csv.gz", usecols=["text", "label", "split"])
    words = json.loads((WORK / "email_words.json").read_text())
    tr, va = df.split.eq("train"), df.split.eq("val")
    tried, best = [], None
    for c in (1.0, 5.0, 20.0):
        pipe = make_pipeline(
            TfidfVectorizer(vocabulary=words, token_pattern=r"[a-z']+", sublinear_tf=True),
            LogisticRegression(alpha=1 / c, class_weight="balanced", max_iter=2000))
        pipe.fit(df.text[tr], df.label[tr])
        p = pipe.predict_proba(df.text[va])[:, 1]
        score = {"C": c, "average_precision": round(float(average_precision_score(df.label[va], p)), 4),
                 "recall_at_1pct_fpr": round(recall_at(df.label[va].values, p), 4)}
        tried.append(score)
        print("email", score, flush=True)
        if best is None or score["average_precision"] > best[0]["average_precision"] + 0.002:
            best = (score, pipe)
    joblib.dump({"pipeline": best[1], "version": version}, MODELS / "email_model.joblib", compress=3)
    vocab, coef = best[1][0].get_feature_names_out(), best[1][1].coef_[0]
    order = np.argsort(coef)
    return {"chosen": best[0], "tried": tried, "train_rows": int(tr.sum()), "words": len(words),
            "most_phishing_words": [str(vocab[i]) for i in order[::-1][:25]],
            "most_normal_words": [str(vocab[i]) for i in order[:25]]}


def main() -> None:
    MODELS.mkdir(exist_ok=True)
    version = dt.date.today().strftime("%Y.%m.%d")
    info = {"version": version, "trained": dt.date.today().isoformat(), "scikit_learn": sklearn.__version__,
            "url": train_urls(version), "email": train_emails(version)}
    (MODELS / "training.json").write_text(json.dumps(info, indent=1))
    for f in ("url_model.joblib", "email_model.joblib"):
        print(f, round((MODELS / f).stat().st_size / 1e6, 1), "MB")


if __name__ == "__main__":
    main()
