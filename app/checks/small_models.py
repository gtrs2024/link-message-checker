"""Runs the two trained models from plain tables of numbers.

ml/train.py trains them with scikit-learn and saves them in this form. The live
site then doesn't need scikit-learn, which would take over half of the memory
of a free server. Tests check that the answers are the same.
"""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path

import numpy as np


class LinkForest:
    """A random forest: many trees of yes/no questions. The answer is the average
    of the leaves that the address ends up in."""

    def __init__(self, path: Path):
        with np.load(path, allow_pickle=False) as z:
            self.version, self.features = str(z["version"]), z["features"].tolist()
            self.roots, self.depth = z["roots"], int(z["depth"])
            self.question, self.limit = z["question"], z["limit"]      # "is this feature <= limit?"
            self.yes, self.no, self.answer = z["yes"], z["no"], z["answer"]

    def probability(self, rows) -> np.ndarray:
        """Chance of phishing for each row of features."""
        rows = np.asarray(rows, dtype=np.float32)
        out = np.empty(len(rows))
        for start in range(0, len(rows), 2000):
            part = rows[start:start + 2000]
            line = np.arange(len(part))[:, None]
            node = np.tile(self.roots, (len(part), 1))
            for _ in range(self.depth):          # a leaf points to itself, so early arrivals just wait
                node = np.where(part[line, self.question[node]] <= self.limit[node], self.yes[node], self.no[node])
            out[start:start + 2000] = self.answer[node].mean(axis=1, dtype=np.float64)
        return out


class EmailWords:
    """TF-IDF and logistic regression: every word has a weight, rare words count
    more, and the total becomes a chance between 0 and 1."""

    def __init__(self, path: Path):
        data = json.loads(path.read_text(encoding="utf-8"))
        self.version, self.start, self.words = data["version"], data["start"], data["words"]

    def probability(self, text: str) -> float:
        counts = Counter(w for w in re.findall(r"[a-z']+", text) if w in self.words)
        size = total = 0.0
        for word, n in counts.items():
            rarity, weight = self.words[word]
            value = (1 + math.log(n)) * rarity
            size += value * value
            total += value * weight
        total = self.start + (total / math.sqrt(size) if size else 0.0)
        return 1 / (1 + math.exp(-total))
