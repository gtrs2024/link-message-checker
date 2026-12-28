"""What a check found. Codes, not sentences, so that the website, the PDF and
the API can all show the same result in English or Hindi."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

FOUND, CLEAR, FAILED, SKIPPED = "found", "clear", "failed", "skipped"
# found   = a warning sign        clear   = checked, nothing found
# failed  = "Couldn't check"      skipped = "Not checked" / doesn't apply


@dataclass
class Finding:
    check: str                      # which row of the report it belongs to
    code: str                       # which sentence to show
    status: str = FOUND
    weight: float = 0.0             # 0..1, how much it matters inside its check
    params: dict = field(default_factory=dict)

    @property
    def effect(self) -> str:
        if self.status != FOUND or self.weight < 0.05:
            return "none"
        return "strong" if self.weight >= 0.5 else "medium" if self.weight >= 0.25 else "weak"

    def public(self) -> dict:
        d = asdict(self)
        d.pop("weight")             # exact weights are never published
        return d | {"effect": self.effect}


def combine(weights) -> float:
    """Several signs together count for more than one, but never above 1."""
    left = 1.0
    for w in weights:
        left *= 1 - min(max(w, 0.0), 1.0)
    return 1 - left
