"""Build the email training, validation and test sets.

Phishing: the Nazario corpus. Normal: Enron and SpamAssassin ("ham" only).
Ordinary spam is left out, because spam is not the same thing as phishing.
Near-duplicate emails always go to the same split, so the test stays honest.

Run:  python -m ml.prepare_emails
"""
from __future__ import annotations

import csv
import hashlib
import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path

import pandas as pd

from app.checks.email_text import language, normalise

RAW, WORK = Path("data/raw"), Path("data/work")
FILES = {"nazario": ("Nazario.csv", 1), "enron": ("Enron.csv", 0), "spamassassin": ("SpamAssasin.csv", 0)}
MASK = (1 << 64) - 1


def signature(text: str, size: int = 32) -> list[int]:
    """MinHash: two emails that share most 4-word phrases get similar signatures."""
    words = text.split()
    phrases = {" ".join(words[i:i + 4]) for i in range(max(1, len(words) - 3))}
    hashes = [int.from_bytes(hashlib.blake2b(p.encode(), digest_size=8).digest(), "big") for p in phrases]
    rng = random.Random(11)
    out = []
    for _ in range(size):
        a, b = rng.getrandbits(64) | 1, rng.getrandbits(64)
        out.append(min((a * h + b) & MASK for h in hashes))
    return out


def group_duplicates(texts: list[str]) -> list[int]:
    """Emails sharing any 4-number band of their signature form one group."""
    parent = list(range(len(texts)))

    def root(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    bands: dict[tuple, int] = {}
    for i, text in enumerate(texts):
        sig = signature(text)
        for b in range(0, 32, 4):
            key = (b, *sig[b:b + 4])
            if key in bands:
                parent[root(i)] = root(bands[key])
            else:
                bands[key] = i
    return [root(i) for i in range(len(texts))]


def main() -> None:
    csv.field_size_limit(10**9)
    WORK.mkdir(parents=True, exist_ok=True)
    frames = []
    for source, (name, label) in FILES.items():
        d = pd.read_csv(RAW / name)
        d = d[d.label == label]
        if source == "enron":
            d = d.sample(9000, random_state=2)          # enough, and keeps this quick
        text = d.subject.fillna("").astype(str) + "\n" + d.body.fillna("").astype(str)
        frames.append(pd.DataFrame({"raw": text.str.slice(0, 20_000), "label": label, "source": source}))
    df = pd.concat(frames, ignore_index=True)
    df = df[df.raw.map(language).eq("en")]
    df["text"] = df.raw.map(normalise)
    df = df[df.text.str.split().str.len().between(8, 3000)].drop_duplicates("text").reset_index(drop=True)
    df["group"] = group_duplicates(df.text.str.slice(0, 4000).tolist())

    # At most 3 copies of any near-identical message.
    df = df.sample(frac=1, random_state=4)
    df = df[df.groupby("group").cumcount() < 3].reset_index(drop=True)
    where = df.group.map(lambda g: int(hashlib.sha256(f"mail{g}".encode()).hexdigest()[:8], 16) / 2**32)
    df["split"] = ["train" if w < .7 else "val" if w < .85 else "test" for w in where]

    # Keep only words used by both phishing and normal emails. A word that lives
    # on one side only (a company, a mailing list) identifies the dataset, not
    # phishing.
    seen: dict[str, Counter] = defaultdict(Counter)
    for text, source in zip(df.text[df.split.eq("train")], df.source[df.split.eq("train")]):
        for w in set(text.split()):
            seen[w][source] += 1
    shared = sorted(w for w, c in seen.items() if c["nazario"] >= 5 and c["enron"] + c["spamassassin"] >= 5 and len(w) > 1)
    (WORK / "email_words.json").write_text(json.dumps(shared))
    df.to_csv(WORK / "emails.csv.gz", index=False)
    print(df.groupby(["split", "source"]).size().unstack().to_string())
    a = {s: set(df.group[df.split.eq(s)]) for s in ("train", "val", "test")}
    print("near-duplicate groups shared between splits:", len(a["train"] & a["val"]) + len(a["train"] & a["test"]) + len(a["val"] & a["test"]))
    print(len(shared), "words kept of", len(seen))


if __name__ == "__main__":
    main()
