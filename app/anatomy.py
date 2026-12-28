"""Words for "The link, taken apart" and "What gave them away".

Both only re-tell what the checks already found. Nothing here adds to the score.
"""
from __future__ import annotations

from .i18n import Translator

SHOWN = 64                    # longest page part to show in large type
IMITATES = ("brand_lookalike", "brand_other_ending", "brand_in_domain", "brand_typo", "brand_in_subdomain")
ODD_NAME = ("ip_host", "shortener", "shared_host", "punycode", "hidden_characters", "random_name", "many_digits",
            "many_hyphens", "long_host", "words_in_host", "cheap_ending", "age_young")
AGES = {"age_new": "new", "age_young": "date", "age_old": "date", "age_reserved": "reserved", "age_not_registered": "missing"}


def explain(r: dict, t: Translator) -> dict | None:
    """The parts of the link, each with a label, a note and a tone (high, warn or plain)."""
    pieces = r["subject"].get("parts") or r["subject"].get("worst_parts")
    if not pieces:
        return None
    rows = {row["code"]: row for row in r["rows"]}
    found = {code: row for code, row in rows.items() if row["status"] == "found"}

    def say(kind: str, label: str, note: str, tone: str = "plain", **blanks) -> dict:
        return {"kind": kind, "label": t(f"parts.{label}"), "note": t(f"parts.{note}", **blanks) if note else "", "tone": tone}

    def first(*codes: str) -> dict | None:
        return next((found[c] for c in codes if c in found), None)

    out, cut = [], False
    for kind, text in pieces:
        if kind == "scheme":
            part = say(kind, "https", "https_note") if text.startswith("hxxps") else say(kind, "http", "http_note")
        elif kind == "sub":
            if bait := first("brand_in_subdomain"):
                part = say(kind, "bait", "bait_note", "warn", brand=bait["params"]["brand"])
            else:
                part = say(kind, "sub", "sub_note", "warn" if "many_subdomains" in found else "plain")
        elif kind == "domain":
            part = _domain(rows, found, first, say, t)
        elif kind == "port":
            part = say(kind, "port", "port_note", "warn")
        else:
            if text == "/":
                continue
            if words := first("words_in_path"):
                part = say(kind, "page", "page_words", "warn", words=words["params"]["words"])
            elif brand := first("brand_in_path"):
                part = say(kind, "page", "page_brand", "warn", brand=brand["params"]["brand"])
            elif "heavy_encoding" in found:
                part = say(kind, "page", "page_code", "warn")
            else:
                part = say(kind, "page", "page_note")
            if len(text) > SHOWN:
                text, cut = text[:SHOWN - 1] + "…", True
        out.append(part | {"text": text})
    length = sum(len(p["text"]) for p in out)
    return {"parts": out, "cut": cut, "size": "big" if length <= 46 else "mid" if length <= 62 else "small",
            "full": r["subject"].get("url") or r["subject"].get("worst_url")}


def _domain(rows, found, first, say, t) -> dict:
    copied, listed = first(*IMITATES), any(row["check"] == "blocklist" for row in found.values())
    high = listed or "age_new" in found or (copied and copied["effect"] == "strong")
    tone = "high" if high else "warn" if copied or first(*ODD_NAME) else "plain"
    label = ("number" if "ip_host" in found else "shortener" if "shortener" in found
             else "shared" if "shared_host" in found else "owner")
    notes = []
    if listed:
        notes.append(t("parts.listed"))
    if copied:
        notes.append(t("parts.not_brand", brand=copied["params"]["brand"]))
    elif "brand_official" in rows:
        notes.append(t.finding(rows["brand_official"]))
    if label != "owner":
        notes.append(t(f"parts.{label}_note"))
    else:
        for code, words in AGES.items():
            if code in rows:
                notes.append(t(f"parts.age_{words}", **rows[code]["params"]))
    return say("domain", label, "", tone) | {"note": " ".join(notes) or t("parts.owner_note")}


# --- a list of links -----------------------------------------------------------

def _sign(row: dict) -> str:
    code = row["code"]
    if row["check"] in ("brand", "blocklist", "age"):
        return row["check"]
    if code in ("model_high", "model_medium", "words_in_host", "words_in_path"):
        return "pattern"
    return "hidden" if code == "shortener" else "odd"


def signs(results: list[dict], t: Translator) -> dict:
    """How many links in this list showed each kind of sign, most common first."""
    good = [r for r in results if "error" not in r]
    counts: dict[str, int] = {}
    for r in good:
        for name in {_sign(row) for row in r["rows"] if row["status"] == "found"}:
            counts[name] = counts.get(name, 0) + 1
    order = sorted(counts.items(), key=lambda c: (-c[1], c[0]))
    return {"total": len(good), "rows": [{"text": t(f"signs.{k}"), "count": n, "width": round(100 * n / len(good), 1)} for k, n in order]}


def filters(results: list[dict]) -> list[tuple[str, int]]:
    """The buttons above the list, for the labels that are in it."""
    labels = [r.get("label", "error") for r in results]
    return [("all", len(labels))] + [(x, labels.count(x)) for x in ("high", "suspicious", "none", "unknown", "error")
                                     if labels.count(x)]
