"""The live site runs the trained models without scikit-learn. These tests train
small models here and check that both ways give the same answers."""
import subprocess
import sys

import numpy as np
import pytest

from app.checks.small_models import EmailWords, LinkForest

pytest.importorskip("sklearn")
from sklearn.ensemble import RandomForestClassifier  # noqa: E402

from ml import train  # noqa: E402


def test_the_forest_gives_the_same_answers(tmp_path, monkeypatch):
    monkeypatch.setattr(train, "MODELS", tmp_path)
    rng = np.random.default_rng(0)
    X = np.round(rng.normal(size=(3000, len(train.FEATURES))), 1).astype(np.float32)      # many exact ties
    y = (X[:, 0] + X[:, 1] * X[:, 2] + rng.normal(size=3000) > 0).astype(int)
    forest = RandomForestClassifier(20, min_samples_leaf=3, random_state=0).fit(X, y)
    train.save_forest(forest, "t")
    small = LinkForest(tmp_path / "link_model.npz")
    assert small.features == list(train.FEATURES)
    assert np.abs(small.probability(X) - forest.predict_proba(X)[:, 1]).max() < 1e-6


def test_the_email_model_gives_the_same_answers(tmp_path, monkeypatch):
    monkeypatch.setattr(train, "MODELS", tmp_path)
    texts = ["verify your account now", "lunch at noon", "verify verify the bank account", "see you at the meeting at noon"] * 5
    pipe = train.email_pipeline(["account", "at", "bank", "lunch", "noon", "verify", "don't"], 1.0).fit(texts, [1, 0, 1, 0] * 5)
    train.save_words(pipe, "t")
    small = EmailWords(tmp_path / "email_model.json")
    for text in texts[:4] + ["", "nothing known here", "verify at at at noon"]:
        assert small.probability(text) == pytest.approx(pipe.predict_proba([text])[0, 1], abs=1e-9)


def test_the_live_site_does_not_load_scikit_learn():
    code = "import sys, app.main; from app import scan; scan.model_version(); print([m for m in ('sklearn', 'scipy', 'pandas', 'joblib') if m in sys.modules])"
    out = subprocess.run([sys.executable, "-W", "ignore", "-c", code], capture_output=True, text=True, timeout=60)
    assert out.stdout.strip() == "[]", out.stdout + out.stderr[-500:]
