"""Run the right checks for whatever was submitted and build one result.

The result is a plain dictionary of codes and numbers. It never contains email
text, file contents, or an address that isn't defanged, so it is safe to show,
sign and put into a report.
"""
from __future__ import annotations

import datetime as dt
from concurrent.futures import ThreadPoolExecutor

from .checks import url_check
from .checks.attachments import check_attachment
from .checks.brands import check_brands, is_official
from .checks.domain_check import DomainResult, check_domain, on_a_list
from .checks.email_check import EmailResult, check_email
from .checks.finding import FAILED, FOUND, SKIPPED, Finding, combine
from .checks.qr import BadImage, read_qr
from .checks.url_check import check_address
from .checks.urltools import BadURL, ParsedURL, defang, defang_parts, defanged_domain, parse
from .config import get_settings
from .risk import decide, raw_score

_links = ThreadPoolExecutor(6, thread_name_prefix="link")
ORDER = ["address", "age", "brand", "blocklist", "wording", "sender", "auth", "links", "attachment"]


class NothingToScan(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def model_version() -> str:
    model = url_check.load_model()
    return model.version if model else "none"


def _one_url(url: ParsedURL) -> tuple[float | None, list[Finding], DomainResult]:
    value, findings = check_address(url, is_official(url))
    return value, findings, check_domain(url)


def _result(kind: str, findings: list[Finding], *, url=None, domain: DomainResult | None = None, email=None,
            subject: dict, services: list[str]) -> dict:
    hidden = any(f.code in ("shortener", "link_shortened") for f in findings)
    lookups_failed = bool(domain and domain.age_failed and domain.lists_failed)
    risk = decide(url, domain.value if domain else None, email, listed=bool(domain and domain.listed),
                  age_and_lists_failed=lookups_failed, any_failed=any(f.status == FAILED for f in findings),
                  hidden_destination=hidden)
    advice = "hidden" if risk.label == "unknown" and hidden and not lookups_failed else risk.label
    rows = sorted((f.public() for f in findings), key=lambda f: ORDER.index(f["check"]))
    return {"kind": kind, "score": risk.score, "label": risk.label, "advice": advice, "partial": risk.partial,
            "listed": bool(domain and domain.listed), "rows": rows, "subject": subject,
            "services": sorted(set(services)), "model": model_version(),
            "time": dt.datetime.now(dt.UTC).isoformat(timespec="seconds")}


def _url_subject(url: ParsedURL) -> dict:
    return {"url": defang(url), "url_short": defang(url, keep_query=False), "domain": defanged_domain(url), "parts": defang_parts(url)}


def scan_url(text: str) -> dict:
    """Raises BadURL if the text isn't a web address."""
    url = parse(text, get_settings().max_url_length)
    value, findings, domain = _one_url(url)
    return _result("url", findings + domain.findings, url=value, domain=domain, subject=_url_subject(url),
                   services=domain.services)


def quick_look(url: ParsedURL) -> tuple[bool, float]:
    value, _ = check_address(url, is_official(url))
    return on_a_list(url), raw_score(value, combine(f.weight for f in check_brands(url)), None)


def scan_message(data: str | bytes) -> dict:
    """Pasted text, raw source with headers, or the bytes of an .eml file."""
    if not data.strip():
        raise NothingToScan("empty")
    if len(data if isinstance(data, bytes) else data.encode()) > get_settings().max_email_bytes:
        raise NothingToScan("too_big")
    mail = check_email(data)
    return _message_result(mail, short=isinstance(data, str) and len(data) < 500 and not mail.sender)


def _message_result(mail: EmailResult, short: bool) -> dict:
    limit = get_settings().max_links_per_email
    findings, links = list(mail.findings), mail.links
    if len(links) > limit:
        # Look at every link offline first, so ten harmless links at the top
        # can't push the real one out of the full check.
        links = sorted(links, key=quick_look, reverse=True)[:limit]
    best_value, best, best_url, services = None, None, None, []
    best_findings: list[Finding] = []
    if links:
        checked = list(zip(links, _links.map(_one_url, links)))
        # The riskiest link speaks for the whole message.
        best_url, (best_value, best_findings, best) = max(
            checked, key=lambda c: (c[1][2].listed, raw_score(c[1][0], c[1][2].value, None)))
        for _, (_, _, domain) in checked:
            services += domain.services
    if len(mail.links) > len(links):
        findings.append(Finding("links", "links_over_limit", FAILED, params={"checked": len(links), "total": len(mail.links)}))
    if short and not any(f.code == "short_rules_only" for f in findings):
        findings.append(Finding("wording", "short_message", SKIPPED))
    subject = {"sender": mail.sender, "language": mail.language, "links": [defang(u) for u in links],
               "link_total": len(mail.links),
               "files": [{k: f[k] for k in ("name", "type", "size", "sha256")} for f in mail.files]}
    if best_url:
        subject |= {f"worst_{k}": v for k, v in _url_subject(best_url).items()}
    return _result("email", findings + best_findings + (best.findings if best else []), url=best_value, domain=best,
                   email=mail.value, subject=subject, services=services)


def scan_file(name: str, data: bytes) -> dict:
    """One uploaded file: name, double extension, real type and hash only."""
    if not data:
        raise NothingToScan("empty")
    info = check_attachment(name, data)
    value = combine(f.weight for f in info["findings"] if f.status == FOUND)
    return _result("file", info["findings"], email=value, services=[],
                   subject={"files": [{k: info[k] for k in ("name", "type", "size", "sha256")}]})


def scan_qr(data: bytes) -> dict:
    """Decode the QR code here, then scan the address inside it."""
    try:
        texts = read_qr(data)
    except BadImage as exc:
        raise NothingToScan(exc.code) from None
    for text in texts:
        try:
            result = scan_url(text)
        except BadURL:
            continue
        result["kind"] = "qr"
        result["subject"]["qr_count"] = len(texts)
        return result
    if any(t.lower().startswith("upi:") for t in texts):
        raise NothingToScan("qr_upi")
    raise NothingToScan("qr_no_url")


def split_bulk(text: str) -> list[str]:
    lines = [line.strip().strip(",;") for line in text.replace("\r", "\n").split("\n")]
    return [line for line in lines if line]


def scan_bulk(items: list[str]) -> list[dict]:
    """Up to 50 addresses. A line that can't be read becomes a row, not an error."""
    def one(text: str) -> dict:
        try:
            result = scan_url(text)
            del result["subject"]["parts"]           # the list doesn't show them, so keep the page small
            return result
        except BadURL as exc:
            return {"kind": "url", "error": exc.code, "subject": {"url": ""}}
    items = list(dict.fromkeys(items))[: get_settings().max_bulk]
    return list(_links.map(one, items))


def scan_anything(text: str) -> dict:
    """The single paste box: an address on its own is a URL, anything else is a message."""
    text = text.strip()
    if not text:
        raise NothingToScan("empty")
    try:
        parse(text, get_settings().max_url_length)
        return scan_url(text)
    except BadURL as exc:
        if exc.code in ("scheme", "too_long") and not any(c.isspace() for c in text):
            raise
        if len(text.split()) < 2:
            raise
    return scan_message(text)
