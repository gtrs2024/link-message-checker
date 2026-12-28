"""Domain age, blocklists, Safe Browsing: answers, caching and failures."""
import base64
import datetime as dt
import hashlib

import httpx
import pytest

from app import scan
from app.checks.domain_check import check_age, check_domain
from app.checks.urltools import parse
from app.db import session
from app.lookups import blocklists, cache, rdap, safebrowsing
from app.models import SavedList

TODAY = dt.date(2026, 12, 28)


def test_domain_age(network, registry):
    registry("2026-12-20T00:00:00Z")
    f = check_age(parse("https://www.new-shop.com/x"), TODAY)
    assert (f.code, f.params["days"], f.effect) == ("age_new", 8, "medium")
    assert len(network.requests) == 1
    check_age(parse("https://other.new-shop.com/y"), TODAY)
    assert len(network.requests) == 1                       # the second answer came from the cache


def test_old_domains_add_nothing(registry):
    f = check_age(parse("https://old-shop.com/"), TODAY)
    assert f.status == "clear" and f.weight == 0


@pytest.mark.parametrize("status, code", [(404, "age_not_registered"), (429, "age_failed"), (500, "age_failed")])
def test_registry_failures_are_not_good_news(registry, status, code):
    registry(status=status)
    f = check_age(parse("https://some-shop.com/"))
    assert (f.code, f.status) == (code, "failed")


def test_registry_timeout(network):
    f = check_age(parse("https://some-shop.com/"))          # no answer is set up, so it can't connect
    assert f.status == "failed"
    health = {h.service: h for h in cache.all_health()}["rdap"]
    assert (health.ok, health.failed, health.last_error) == (0, 1, "ConnectError")


def test_broken_registry_reply(network, registry):
    for host in list(network.answers):
        network.answers[host] = lambda r: httpx.Response(200, content=b"<html>not json")
    with pytest.raises(rdap.LookupFailed):
        rdap.domain_created("some-shop.com")


def test_blocklist_match_gives_at_least_95(lists, registry):
    r = scan.scan_url("https://www.listed.example/login/?x=1")
    assert r["score"] >= 95 and r["label"] == "high" and r["listed"]
    assert scan.scan_url("https://sub.bad-domain.example/")["score"] >= 95
    assert not scan.scan_url("https://listed.example/other")["listed"]


def test_big_sites_can_never_be_blocked_whole():
    blocklists.build("phishing_database", ["https://bit.ly/bad1", "https://google.com/", "https://sites.google.com/view/bad"],
                     ["google.com", "bit.ly", "hdfcbank.com"])
    listed = lambda u: blocklists.is_listed("phishing_database", parse(u))      # noqa: E731
    assert listed("https://bit.ly/bad1") and listed("https://sites.google.com/view/bad")
    assert not any(map(listed, ("https://google.com/", "https://bit.ly/good", "https://netbanking.hdfcbank.com/")))


def test_a_missing_or_old_list_is_couldnt_check(registry, lists, monkeypatch):
    url = parse("https://some-shop.com/")
    monkeypatch.setattr(blocklists, "MAX_AGE", dt.timedelta(seconds=-1))
    result = check_domain(url)
    assert result.lists_failed and not result.listed


def test_not_enough_information_when_age_and_lists_both_fail():
    r = scan.scan_url("https://www.some-quiet-shop.com/")
    assert r["label"] == "unknown" and r["partial"]


def test_a_high_score_still_wins_when_lookups_fail():
    r = scan.scan_url("http://hdfcbank-kyc-verify-login.xyz/secure/login.php")
    assert r["label"] == "high" and r["partial"]


def test_downloading_a_list_and_keeping_a_copy(network):
    links = "\n".join(f"http://site{i}.example/a" for i in range(1200))
    network.answers["phish.co.za"] = lambda r: httpx.Response(200, text=links if "links" in r.url.path else "bad.example\nwww.worse.example")
    assert blocklists.update("phishing_database")["links"] == 1200
    assert blocklists.is_listed("phishing_database", parse("https://worse.example/"))
    for f in blocklists.FOLDER.glob("*"):                                   # the host wiped its disk
        f.unlink()
    blocklists._load.cache_clear()
    blocklists._use_copy("phishing_database")
    assert blocklists.is_listed("phishing_database", parse("http://site7.example/a/"))
    with session() as db:
        assert db.get(SavedList, "phishing_database").data[:2] == b"PK"


def test_an_empty_download_does_not_replace_a_good_list(network, lists):
    network.answers["phish.co.za"] = lambda r: httpx.Response(200, text="")
    with pytest.raises(RuntimeError):
        blocklists.update("phishing_database")
    assert blocklists.is_listed("phishing_database", parse("http://listed.example/login"))


# --- Safe Browsing -------------------------------------------------------------

def test_safe_browsing_expressions_match_googles_documented_example():
    got = safebrowsing.expressions(parse("http://a.b.com/1/2.html?param=1"))
    assert got == ["a.b.com/1/2.html?param=1", "a.b.com/1/2.html", "a.b.com/", "a.b.com/1/",
                   "b.com/1/2.html?param=1", "b.com/1/2.html", "b.com/", "b.com/1/"]


def test_safe_browsing_match_and_cache(network, settings):
    settings(safe_browsing_key="k")
    digest = hashlib.sha256(b"listed-shop.com/").digest()
    body = {"fullHashes": [{"fullHash": base64.b64encode(digest).decode(), "fullHashDetails": [{"threatType": "SOCIAL_ENGINEERING"}]}],
            "cacheDuration": "600s"}
    network.answers["safebrowsing.googleapis.com"] = lambda r: httpx.Response(200, json=body)
    url = parse("https://listed-shop.com/any/page")
    assert safebrowsing.is_listed(url) and safebrowsing.is_listed(url)
    assert len(network.requests) == 1
    sent = network.requests[0].url.params.get_list("hashPrefixes")
    assert all(len(base64.b64decode(p)) == 4 for p in sent) and "listed-shop" not in str(network.requests[0].url)
    assert not safebrowsing.is_listed(parse("https://different-shop.com/"))


def test_safe_browsing_failure_is_reported_as_such(network, settings, registry, lists):
    settings(safe_browsing_key="k")
    network.answers["safebrowsing.googleapis.com"] = lambda r: httpx.Response(403)
    r = scan.scan_url("https://some-shop.com/")
    assert r["partial"] and any(x["code"] == "list_failed" and x["params"]["list"] == "safe_browsing" for x in r["rows"])


def test_googles_required_credit_and_notice(client, network, settings, registry, lists):
    notice, advisory = "Safe Browsing isn", "https://developers.google.com/safe-browsing/v4/advisory"
    form = {"data": {"text": "https://bad-shop.com/login"}, "headers": {"Origin": "http://testserver"}}
    assert notice not in client.get("/about").text and advisory not in client.post("/check", **form).text
    settings(safe_browsing_key="k")
    assert notice in client.get("/about").text
    full = hashlib.sha256(b"bad-shop.com/").digest()
    body = {"fullHashes": [{"fullHash": base64.b64encode(full).decode(), "fullHashDetails": [{"threatType": "SOCIAL_ENGINEERING"}]}], "cacheDuration": "300s"}
    network.answers["safebrowsing.googleapis.com"] = lambda r: httpx.Response(200, json=body)
    page = client.post("/check", **form).text
    assert "Advisory provided by Google" in page and advisory in page
