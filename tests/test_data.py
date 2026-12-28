"""Checks on the prepared training data. Skipped if it hasn't been built."""
from pathlib import Path

import pandas as pd
import pytest

WORK = Path(__file__).resolve().parents[1] / "data" / "work"
needs_data = pytest.mark.skipif(not (WORK / "urls.csv.gz").exists(), reason="run ml.prepare_urls and ml.prepare_emails first")


@needs_data
def test_no_domain_is_shared_between_splits():
    df = pd.read_csv(WORK / "urls.csv.gz", usecols=["domain", "split"], low_memory=False)
    names = {k: set(g) for k, g in df.groupby("split").domain}
    pairs = {(a, b): names[a] & names[b] for a in names for b in names if a < b and names[a] & names[b]}
    # One exception is allowed: a genuine site used for tuning may also have had
    # a phishing page reported on it recently. Those are different links.
    assert set(pairs) <= {("login_val", "recent_test")} and sum(map(len, pairs.values())) <= 3


@needs_data
def test_training_never_shares_a_domain_with_any_test_set():
    df = pd.read_csv(WORK / "urls.csv.gz", usecols=["domain", "split"], low_memory=False)
    train = set(df.domain[df.split == "train"])
    assert not train & set(df.domain[df.split != "train"])


@needs_data
def test_no_near_duplicate_email_group_is_in_two_splits():
    df = pd.read_csv(WORK / "emails.csv.gz", usecols=["group", "split"])
    assert (df.groupby("group").split.nunique() == 1).all()
