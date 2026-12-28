"""Check 2: domain age, brand imitation and blocklists."""
from __future__ import annotations

import datetime as dt
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from ..config import get_settings
from ..lookups import blocklists, rdap, safebrowsing
from .brands import check_brands, is_official, owner
from .finding import CLEAR, FAILED, FOUND, SKIPPED, Finding, combine
from .url_check import is_shortener
from .url_features import on_shared_host, owner_domain
from .urltools import ParsedURL, defang_host

RESERVED = {"example", "test", "invalid", "localhost"}      # never real sites, so never looked up
_pool = ThreadPoolExecutor(8, thread_name_prefix="lookup")


@dataclass
class DomainResult:
    value: float | None
    findings: list[Finding] = field(default_factory=list)
    listed: bool = False
    age_failed: bool = False
    lists_failed: bool = False
    services: list[str] = field(default_factory=list)       # outside services actually asked


def age_weight(days: int) -> float:
    for limit, weight in ((7, 0.6), (30, 0.45), (90, 0.3), (180, 0.2), (365, 0.1)):
        if days < limit:
            return weight
    return 0.0


def check_age(url: ParsedURL, today: dt.date | None = None, short: bool = False) -> Finding:
    if short:                # the shortener's own age says nothing about where the link goes
        return Finding("age", "age_shortener", SKIPPED)
    if url.is_ip:
        return Finding("age", "age_no_domain", SKIPPED)
    if on_shared_host(url):
        return Finding("age", "age_shared_host", SKIPPED, params={"host": defang_host(owner_domain(url))})
    if not get_settings().rdap_enabled:
        return Finding("age", "age_off", FAILED)
    if url.suffix.rsplit(".", 1)[-1] in RESERVED:
        return Finding("age", "age_reserved", SKIPPED)
    try:
        created = rdap.domain_created(owner_domain(url))
    except rdap.LookupFailed as exc:
        code = {"not_registered": "age_not_registered", "no_server": "age_no_service"}.get(str(exc), "age_failed")
        return Finding("age", code, FAILED)
    if created is None:
        return Finding("age", "age_not_published", FAILED)
    days = max(0, ((today or dt.date.today()) - created).days)
    weight = age_weight(days)
    params = {"date": created.isoformat(), "days": days, "years": days // 365}
    if weight:
        return Finding("age", "age_new" if days < 90 else "age_young", FOUND, weight, params)
    return Finding("age", "age_old", CLEAR, params=params)


def check_lists(url: ParsedURL) -> tuple[list[Finding], list[str]]:
    """One finding for each blocklist we asked."""
    out, asked = [], []
    jobs = [(n, lambda n=n: blocklists.is_listed(n, url)) for n in blocklists.enabled()]
    if get_settings().safe_browsing_key and url.suffix.rsplit(".", 1)[-1] not in RESERVED:
        jobs.append(("safe_browsing", lambda: safebrowsing.is_listed(url)))
        asked.append("safe_browsing")
    for name, job in jobs:
        try:
            hit = job()
            out.append(Finding("blocklist", f"listed_{name}" if hit else "not_listed", FOUND if hit else CLEAR,
                               1.0 if hit else 0.0, {"list": name}))
        except Exception:
            out.append(Finding("blocklist", "list_failed", FAILED, params={"list": name}))
    return out, asked


def on_a_list(url: ParsedURL) -> bool:
    """Our own copies only. A missing list counts as "no" here, because this is
    used to choose which links to check fully, not to give a result."""
    for name in blocklists.enabled():
        try:
            if blocklists.is_listed(name, url):
                return True
        except RuntimeError:
            pass
    return False


def check_domain(url: ParsedURL, lookups: bool = True) -> DomainResult:
    """`lookups=False` runs only the parts that need no outside answer (tuning)."""
    result = DomainResult(None)
    imitation = check_brands(url)
    short = is_shortener(url)
    if lookups:
        age_job, list_job = _pool.submit(check_age, url, None, short), _pool.submit(check_lists, url)
        age, (lists, asked) = age_job.result(), list_job.result()
        result.findings += [age] + lists
        result.age_failed = age.status == FAILED
        # Every list must fail before we say blocklists couldn't be checked.
        result.lists_failed = bool(lists) and all(f.status == FAILED for f in lists)
        result.listed = any(f.status == FOUND for f in lists)
        result.services = asked + (["rdap"] if age.code not in
                                   ("age_no_domain", "age_shared_host", "age_off", "age_no_service", "age_reserved", "age_shortener") else [])
    if imitation:
        result.findings += imitation
    elif is_official(url):
        result.findings.append(Finding("brand", "brand_official", CLEAR, params={"brand": owner(url).name}))
    else:
        result.findings.append(Finding("brand", "brand_clear", CLEAR))
    if short:                # nor does its name
        result.findings = [f for f in result.findings if f.check != "brand"]
    result.value = round(combine(f.weight for f in result.findings if f.status == FOUND), 4)
    return result
