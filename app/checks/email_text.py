"""Turn an email into words for the model, the same way in training and live."""
from __future__ import annotations

import re

URL = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
ADDRESS = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
# Names, footers and years that belong to the old datasets, not to phishing.
DATASET_WORDS = re.compile(
    r"(?i)\b(enron\w*|jose|nazario|monkey(?:\.org)?|spamassassin\w*|taint|razor|sourceforge|exmh|zzzz\w*|"
    r"ect|hou|ena|vince|kaminski|louise|kitchen|daren|farmer|meter|hpl|nomination|mailman|listinfo|"
    r"(?:19|20)\d\d|jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|"
    r"oct(?:ober)?|nov(?:ember)?|dec(?:ember)?|mon(?:day)?|tue(?:s(?:day)?)?|wed(?:nesday)?|thu(?:rs(?:day)?)?|"
    r"fri(?:day)?|sat(?:urday)?|sun(?:day)?|gmt|utc|est|pst|cst|cdt)\b")


def normalise(text: str) -> str:
    text = text[:20_000].lower()
    # Links and addresses are removed, not replaced by a marker: the phishing set
    # had its links stripped, so "has a link" would wrongly mean "normal".
    text = URL.sub(" ", text)
    text = ADDRESS.sub(" ", text)
    text = DATASET_WORDS.sub(" ", text)
    text = re.sub(r"\b(https?|www|com|org|net|url|subject|re|fw|fwd|am|pm)\b", " ", text)
    text = re.sub(r"\d+", " ", text)
    text = re.sub(r"[^a-z' ]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def language(text: str) -> str:
    """"hi" if a good part of the letters are Devanagari, else "en"."""
    hindi = len(re.findall(r"[\u0900-\u097f]", text))
    latin = len(re.findall(r"[a-zA-Z]", URL.sub(" ", text)))
    return "hi" if hindi >= 10 and hindi > 0.25 * (hindi + latin) else "en"
