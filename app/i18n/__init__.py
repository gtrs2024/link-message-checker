"""Interface text. t("scan.title") finds the words in the chosen language."""
from __future__ import annotations

from collections import defaultdict
from functools import lru_cache
from pathlib import Path

import yaml

LANGUAGES = {"en": "English", "hi": "हिन्दी"}
HERE = Path(__file__).parent


@lru_cache(maxsize=4)
def words(lang: str) -> dict:
    return yaml.safe_load((HERE / f"{lang}.yaml").read_text(encoding="utf-8"))


class Translator:
    def __init__(self, lang: str):
        self.lang = lang if lang in LANGUAGES else "en"

    def get(self, key: str):
        for lang in (self.lang, "en"):
            node = words(lang)
            for part in key.split("."):
                node = node.get(part) if isinstance(node, dict) else None
            if node is not None:
                return node
        return key

    def __call__(self, key: str, **params) -> str:
        text = self.get(key)
        return text.format_map(defaultdict(str, params)) if params and isinstance(text, str) else text

    def finding(self, row: dict) -> str:
        """One finding as a sentence."""
        p = dict(row["params"])
        if "list" in p:
            p["list"] = self(f"service.{p['list']}")
        if row["code"].startswith("brand_"):
            p["official_note"] = self("finding.official_note", official=p["official"]) if p.get("official") else ""
        return self(f"finding.{row['code']}", **p).strip() if p else self(f"finding.{row['code']}")
