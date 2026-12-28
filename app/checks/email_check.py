"""Check 3: an email or message. Everything stays in memory and is discarded.

Accepts plain text, raw source with headers, or an .eml file. HTML is read as
text only: it is never rendered, and nothing it points to is loaded.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from email import message_from_bytes, policy
from email.utils import getaddresses
from functools import lru_cache
from html.parser import HTMLParser

import yaml

from .attachments import check_attachment
from .brands import brands, check_brands, is_official, owner
from .calibration import stretch
from .email_text import language, normalise
from .finding import CLEAR, FAILED, FOUND, SKIPPED, Finding, combine
from .small_models import EmailWords
from .url_check import MODELS, is_shortener
from .url_features import DATA
from .urltools import INVISIBLE, BadURL, ParsedURL, defang_host, find_urls, parse

MAX_PARTS, MAX_ATTACHMENTS, MAX_TEXT = 60, 10, 200_000
FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "aol.com", "proton.me", "icloud.com",
             "protonmail.com", "rediffmail.com", "yandex.com", "mail.com", "gmx.com", "zoho.com", "ymail.com"}


@dataclass
class ReadEmail:
    text: str = ""
    links: list[tuple[str, str]] = field(default_factory=list)      # (visible text, address)
    headers: dict[str, str] | None = None                           # None = not supplied
    auth_results: str = ""
    attachments: list[tuple[str, bytes]] = field(default_factory=list)
    too_many_parts: bool = False
    other_text: str = ""       # the plain version, when there is also an HTML one
    cut: bool = False          # too long to read completely


class _HTMLText(HTMLParser):
    """Collects words and link targets. Never fetches or renders anything."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.text: list[str] = []
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._label: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style", "title"):
            self._skip += 1
        elif tag == "a" and a.get("href"):
            self._close()
            self._href, self._label = a["href"].strip(), []
        elif tag == "form" and (a.get("action") or "").lower().startswith(("http:", "https:")):
            self.links.append(("", a["action"].strip()))
        elif tag in ("p", "br", "div", "tr", "li", "h1", "h2", "h3", "td"):
            self.text.append("\n" if tag != "td" else " ")

    def handle_endtag(self, tag):
        if tag in ("script", "style", "title"):
            self._skip = max(0, self._skip - 1)
        elif tag == "a":
            self._close()

    def _close(self):
        if self._href:
            self.links.append((" ".join("".join(self._label).split()), self._href))
        self._href = None

    def handle_data(self, data):
        if not self._skip:
            self.text.append(data)
            if self._href is not None:
                self._label.append(data)


# A "<" that meets another "<" before any ">" doesn't start a real tag. Python's
# parser becomes extremely slow on thousands of these, so they are removed. Any
# address among them stays in the text, where find_urls() still sees it.
UNCLOSED = re.compile(r"<(?=[^<>]*(?:<|\Z))")
PARSE_SECONDS = 2.0


def html_to_text(html: str) -> tuple[str, list[tuple[str, str]]]:
    reader, end = _HTMLText(), time.monotonic() + PARSE_SECONDS
    html = UNCLOSED.sub(" ", html[:MAX_TEXT])
    try:
        for i in range(0, len(html), 8000):
            reader.feed(html[i:i + 8000])
            if time.monotonic() > end:          # whatever is left is still read as plain text
                reader.text.append(html[i + 8000:])
                break
        else:
            reader.close()
    except Exception:
        pass                                    # broken HTML: keep what was read
    reader._close()
    return re.sub(r"[ \t\xa0]+", " ", "".join(reader.text)), reader.links


HEADER_LINE = re.compile(r"^[A-Za-z][A-Za-z0-9\-]{1,60}:\s", re.M)
MAIN_HEADERS = re.compile(r"^(from|to|subject|date|received|return-path|message-id|mime-version|delivered-to):", re.I | re.M)


def looks_like_source(text: str) -> bool:
    """Does this start with real mail headers, rather than ordinary words?"""
    top = re.split(r"\r?\n\r?\n", text.lstrip(), maxsplit=1)[0]
    names = {m.lower() for m in MAIN_HEADERS.findall(top)}
    return bool(HEADER_LINE.match(text.lstrip())) and len(names) >= 2 and "from" in names


def read_email(data: str | bytes) -> ReadEmail:
    if isinstance(data, str):
        if not looks_like_source(data):
            out = ReadEmail(text=data[:MAX_TEXT], cut=len(data) > MAX_TEXT)
            if re.search(r"<(a|html|body|div|table)\b", data, re.I):
                out.text, out.links = html_to_text(data)
            return out
        data = data.lstrip().encode("utf-8", "replace")
    message = message_from_bytes(data, policy=policy.default)
    out = ReadEmail(headers={})
    for name in ("From", "Reply-To", "Return-Path", "Subject"):
        try:
            out.headers[name] = INVISIBLE.sub("", str(message.get(name, "")))[:500]
        except Exception:                       # malformed header
            out.headers[name] = ""
    try:                                        # only the first: receivers add theirs at the top
        out.auth_results = str((message.get_all("Authentication-Results") or [""])[0])[:4000]
    except Exception:
        pass
    plain, web = [], []
    for i, part in enumerate(message.walk()):
        if i >= MAX_PARTS:
            out.too_many_parts = True
            break
        if part.is_multipart():
            continue
        kind, name = part.get_content_type(), None
        try:
            name = part.get_filename()
        except Exception:
            name = "unnamed"
        if name or part.get_content_disposition() == "attachment" or not kind.startswith("text/"):
            if len(out.attachments) < MAX_ATTACHMENTS and (name or part.get_content_disposition() == "attachment"):
                out.attachments.append((name or "unnamed", part.get_payload(decode=True) or b""))
            continue
        try:
            body = part.get_content()
        except Exception:
            body = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        (web if kind == "text/html" else plain).append(str(body))
    # People see the HTML version, so that is the main text. A harmless plain
    # version beside it must not hide it, so both are checked.
    seen = []
    for html in web:
        words, links = html_to_text(html)
        out.links += links
        seen.append(words)
        out.cut |= len(html) > MAX_TEXT
    first, second = ("\n".join(seen), "\n".join(plain)) if web else ("\n".join(plain), "")
    out.cut |= max(len(first), len(second)) > MAX_TEXT
    out.text = (out.headers.get("Subject", "") + "\n" + first)[:MAX_TEXT]
    out.other_text = second[:MAX_TEXT]
    return out


# --- words ---------------------------------------------------------------------

@lru_cache(maxsize=1)
def phrases() -> dict:
    raw = yaml.safe_load((DATA / "phrases.yaml").read_text(encoding="utf-8"))
    return {name: {"weight": g["weight"],
                   "unless": re.compile(g["unless"], re.I) if g.get("unless") else None,
                   "unless_after": re.compile(g["unless_after"], re.I) if g.get("unless_after") else None,
                   "patterns": [re.compile(p, re.I | re.S) for lang in ("en", "hi") for p in g.get(lang, [])]}
            for name, g in raw.items()}


def check_words(text: str) -> list[Finding]:
    # Nothing over 60 characters without a space is a word. Dropping such runs
    # also stops input built to make the patterns slow.
    text, out = re.sub(r"\S{60,}", " ", INVISIBLE.sub("", text)), []
    for name, group in phrases().items():
        for pattern in group["patterns"]:
            real = False
            for m in pattern.finditer(text):
                # "Never share your OTP" is good advice, not a request.
                before, after = text[max(0, m.start() - 80):m.start()], text[m.end():m.end() + 80]
                advice = (group["unless"] and (group["unless"].search(before) or group["unless"].search(m.group()[:-3]))
                          or group["unless_after"] and group["unless_after"].search(after))
                if not advice:
                    real = True
                    break
            if real:
                out.append(Finding("wording", f"words_{name}", FOUND, group["weight"]))
                break
    return out


@lru_cache(maxsize=1)
def load_model() -> EmailWords | None:
    path = MODELS / "email_model.json"
    return EmailWords(path) if path.exists() else None


# Below this, a text without email headers is probably an SMS or chat message.
# The model learned from emails, and on ordinary Indian SMS it raised a false
# alarm more than a quarter of the time, so short texts get the word rules only.
MIN_WORDS = 30


def model_probability(text: str, is_email: bool = False) -> float | None:
    """None when the model is missing or shouldn't be trusted with this text."""
    model = load_model()
    if model is None or len(text.split()) < (5 if is_email else MIN_WORDS):
        return None
    return model.probability(normalise(text))


# --- headers -------------------------------------------------------------------

def _domain(address: str) -> ParsedURL | None:
    if "@" not in address:
        return None
    try:
        return parse("http://" + address.rsplit("@", 1)[1].strip(" >"))
    except BadURL:
        return None


def check_headers(mail: ReadEmail) -> list[Finding]:
    if mail.headers is None:
        return [Finding("sender", "headers_missing", SKIPPED), Finding("auth", "auth_missing", SKIPPED)]
    out: list[Finding] = []
    name, address = (getaddresses([mail.headers.get("From", "")]) or [("", "")])[0]
    sender = _domain(address)
    reply = _domain((getaddresses([mail.headers.get("Reply-To", "")]) or [("", "")])[0][1])
    if sender:
        shown = defang_host(sender.registered_domain or sender.host)
        if reply and reply.registered_domain != sender.registered_domain:
            weight = 0.45 if reply.registered_domain in FREE_MAIL and sender.registered_domain not in FREE_MAIL else 0.3
            out.append(Finding("sender", "reply_to_differs", FOUND, weight, {
                "sender": shown, "reply": defang_host(reply.registered_domain or reply.host)}))
        for f in check_brands(sender):
            out.append(Finding("sender", "sender_imitates", FOUND, f.weight, {"brand": f.params["brand"], "sender": shown}))
        words = re.sub(r"[^a-z0-9]", "", name.lower())
        for brand in brands():
            named = [n for n in brand.names if (len(n) >= 5 and n in words) or n in re.split(r"[^a-z0-9]+", name.lower())]
            if named and owner(sender) is not brand:
                out.append(Finding("sender", "sender_name_brand", FOUND, 0.55, {"brand": brand.name, "sender": shown}))
                break
        if not out:
            out.append(Finding("sender", "sender_clear", CLEAR, params={"sender": shown}))
    else:
        out.append(Finding("sender", "sender_unreadable", FAILED))
    return out + check_auth(mail.auth_results)


def check_auth(results: str) -> list[Finding]:
    """SPF, DKIM and DMARC, as recorded by the mail server that received it."""
    if not results.strip():
        return [Finding("auth", "auth_missing", SKIPPED)]
    text = re.sub(r"\([^()]*\)", " ", results)
    got: dict[str, set[str]] = {}
    for method, verdict in re.findall(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", text, re.I):
        got.setdefault(method.lower(), set()).add(verdict.lower())
    if not got:
        return [Finding("auth", "auth_missing", SKIPPED)]
    status = {m: "pass" if "pass" in v else "fail" if v & {"fail", "softfail", "permerror", "policy", "reject"} else "none"
              for m, v in got.items()}
    params = {m: status.get(m, "missing") for m in ("spf", "dkim", "dmarc")}
    weight = combine([0.5 if status.get("dmarc") == "fail" else 0, 0.25 if status.get("spf") == "fail" else 0,
                      0.25 if status.get("dkim") == "fail" else 0])
    if weight:
        return [Finding("auth", "auth_failed", FOUND, weight, params)]
    if status.get("dmarc") == "pass" or (status.get("spf") == status.get("dkim") == "pass"):
        return [Finding("auth", "auth_passed", CLEAR, params=params)]
    return [Finding("auth", "auth_weak", FOUND, 0.1, params)]


# --- links ---------------------------------------------------------------------

def check_link_text(links: list[tuple[str, str]]) -> list[Finding]:
    """Link text that shows one site while the link goes to another."""
    for label, target in links:
        shown = find_urls(label, 1)
        if not shown:
            continue
        try:
            a, b = parse(shown[0]), parse(target)
        except BadURL:
            continue
        if a.registered_domain and a.registered_domain != b.registered_domain:
            if is_official(a) and owner(a) is owner(b):
                continue
            return [Finding("links", "link_text_differs", FOUND, 0.6 if owner(a) else 0.45, {
                "shown": defang_host(a.registered_domain), "real": defang_host(b.registered_domain or b.host)})]
    return []


def all_links(mail: ReadEmail) -> list[ParsedURL]:
    out: dict[str, ParsedURL] = {}
    for raw in [t for _, t in mail.links] + find_urls(mail.text) + find_urls(mail.other_text):
        try:
            url = parse(raw)
        except BadURL:
            continue
        out.setdefault(url.host + url.path, url)
    return list(out.values())


@dataclass
class EmailResult:
    value: float | None
    findings: list[Finding]
    links: list[ParsedURL]
    language: str
    sender: str
    files: list[dict]


def check_email(data: str | bytes) -> EmailResult:
    mail = read_email(data)
    lang = language(mail.text)
    findings = check_words(mail.text + "\n\n" + mail.other_text if mail.other_text else mail.text)
    probability = model_probability(mail.text, bool(mail.headers)) if lang == "en" else None
    level = stretch("email", probability) if probability is not None else 0.0
    if level >= 0.44:                           # enough on its own to reach "Suspicious"
        strong = level >= 0.87
        findings.insert(0, Finding("wording", "email_model_high" if strong else "email_model_medium", FOUND, 0.6 if strong else 0.35))
    if not findings:
        findings.append(Finding("wording", "words_clear", CLEAR) if len(mail.text.split()) >= 5
                        else Finding("wording", "words_too_short", SKIPPED))
    if lang == "hi":
        findings.append(Finding("wording", "hindi_limited", SKIPPED))
    elif load_model() is None:
        findings.append(Finding("wording", "email_model_missing", FAILED))
    elif probability is None and len(mail.text.split()) >= 5:
        findings.append(Finding("wording", "short_rules_only", SKIPPED))
    headers = check_headers(mail)
    links = all_links(mail)
    link_findings = check_link_text(mail.links)
    if any(is_shortener(u) for u in links):        # no weight: the address check already counts it
        link_findings.append(Finding("links", "link_shortened", FOUND))
    if not link_findings:
        link_findings.append(Finding("links", "links_match" if links else "no_links", CLEAR if links else SKIPPED))
    files = [check_attachment(name, body) for name, body in mail.attachments]
    file_findings = [f for item in files for f in item["findings"]]
    if mail.cut:
        file_findings.append(Finding("wording", "text_cut", FAILED))
    if mail.too_many_parts:
        file_findings.append(Finding("attachment", "too_many_parts", FAILED))
    result = findings + headers + link_findings + file_findings
    sender = ""
    if mail.headers:
        found = _domain((getaddresses([mail.headers.get("From", "")]) or [("", "")])[0][1])
        sender = defang_host(found.registered_domain or found.host) if found else ""
    return EmailResult(score_email(probability, result), result, links, lang, sender, files)


def score_email(probability: float | None, findings: list[Finding], points=None) -> float:
    words = combine(f.weight for f in findings if f.code.startswith("words_") and f.status == FOUND)
    rest = combine(f.weight for f in findings if f.check != "wording" and f.status == FOUND)
    text = words if probability is None else max(stretch("email", probability, points), 0.8 * words)
    return round(combine([text, rest]), 4)
