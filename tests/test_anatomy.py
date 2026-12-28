"""The link taken apart and the list view."""
import datetime as dt
import re
import threading

import pytest

from app import anatomy, scan
from app.checks.urltools import defang, defang_parts, parse
from app.i18n import Translator
from app.lookups import cache

EN = Translator("en")
ODD_LINKS = ["https://sbi.kyc-update.example/verify/otp", "http://203.0.113.7/secure/login", "http://[2001:db8::1]:8080/a", "https://bit.ly/3xK29ab",
             "https://user:pw@www.a-shop.com:8443/x?next=https://b.example/#frag", "https://a-shop.com", "https://пример.example/вход",
             "https://a.b.c.d.e.f.a-shop.com/" + "x" * 900, "https://" + ".".join(["long" * 12] * 4) + ".example/" + "y" * 300]


@pytest.mark.parametrize("link", ODD_LINKS)
def test_the_parts_add_up_to_the_defanged_link(link, registry):
    url = parse(link)
    for limit in (300, 40):
        parts = defang_parts(url, limit=limit)
        assert "".join(text for _, text in parts) == defang(url, limit=limit) and len(defang(url, limit=limit)) <= limit
    for lang in ("en", "hi"):
        shown = anatomy.explain(scan.scan_url(link), Translator(lang))
        assert shown["parts"][0]["kind"] == "scheme" and all(p["label"] and p["note"] for p in shown["parts"])
        assert not any(p["note"].startswith("parts.") or "{" in p["note"] for p in shown["parts"])
        assert "https://" not in str(shown) and "user:pw" not in str(shown)


def part(link, kind):
    return next(p for p in anatomy.explain(scan.scan_url(link), EN)["parts"] if p["kind"] == kind)


def test_a_brand_in_front_is_bait_and_the_owner_is_somebody_else(registry):
    link = "https://sbi.kyc-update.example/verify/otp"
    assert part(link, "sub")["label"] == "Bait" and "State Bank of India" in part(link, "sub")["note"]
    owner = part(link, "domain")
    assert owner["text"] == "kyc-update[.]example" and owner["tone"] == "high" and "Not State Bank of India's site" in owner["note"]


def test_a_new_domain_a_listed_one_and_an_ordinary_one(registry, lists):
    def days_ago(n):
        return (dt.datetime.now(dt.UTC) - dt.timedelta(days=n)).strftime("%Y-%m-%dT%H:%M:%SZ")
    registry(days_ago(3))
    assert "Registered 3 days ago." in part("https://a-shop.com/", "domain")["note"] and part("https://a-shop.com/", "domain")["tone"] == "high"
    registry(days_ago(4000))
    ordinary = part("https://b-shop.com/", "domain")
    assert ordinary["tone"] == "plain" and ordinary["label"] == "The real owner"
    assert "On a blocklist." in part("https://listed.example/login", "domain")["note"]


def test_no_part_ever_says_a_link_is_safe():
    for lang in ("en", "hi"):
        words = str(Translator(lang).get("parts")) + str(Translator(lang).get("home"))
        assert not re.search(r"\bsafe\b|सुरक्षित", words)


def test_a_message_shows_its_riskiest_link_and_a_message_without_links_shows_none(client, registry):
    page = client.post("/check", data={"text": "Your account will be blocked. Send the OTP at https://sbi.kyc-update.example/verify"}).text
    assert "The riskiest link, taken apart" in page and '<span class="piece" aria-hidden="true">kyc-update[.]example</span>' in page
    page = client.post("/check", data={"text": "Your account will be blocked today. Send the OTP now."}).text
    assert "taken apart" not in page and 'class="piece"' not in page


def test_list_buttons_and_bars_match_the_results(client, registry, lists):
    links = ["https://listed.example/login", "https://sbi.kyc-update.example/verify/otp", "https://shop.example/orders", "javascript:alert(1)"]
    results = scan.scan_bulk(links)
    assert dict(anatomy.filters(results)) == {"all": 4, "high": 2, "none": 1, "error": 1}
    gave = anatomy.signs(results, EN)
    counts = {row["text"]: row["count"] for row in gave["rows"]}
    assert gave["total"] == 3 and counts["On a blocklist"] == 1 and counts["Copies a known brand"] == 1
    assert all(0 < row["width"] <= 100 for row in gave["rows"]) and list(counts.values()) == sorted(counts.values(), reverse=True)
    page = client.post("/check/bulk", data={"urls": "\n".join(links)}).text
    assert page.count('data-label="high"') == 2 and "High risk 2</button>" in page and "Suspicious 0" not in page


def test_a_list_without_signs_says_so(client, registry):
    results = [scan.scan_url("https://www.wikipedia.org/")]
    assert anatomy.signs(results, EN)["rows"] == [] and anatomy.signs([], EN) == {"total": 0, "rows": []}


def test_the_site_is_always_dark_and_visitors_get_no_cookies(client, registry):
    client.cookies.set("theme", "light")                 # left over from when the site had a theme button
    for reply in (client.get("/"), client.get("/about"), client.post("/check", data={"text": "https://a-shop.com/"})):
        assert "theme" not in reply.text.lower() and "set-cookie" not in reply.headers
    assert client.get("/theme/light").status_code == 404


def test_two_checks_can_save_the_same_answer_at_once():
    problems, start = [], threading.Barrier(8)

    def save(key):
        try:
            start.wait()
            cache.put(key, {"days": 3}, 60)
        except Exception as exc:                 # noqa: BLE001 - any failure here would have reached the visitor
            problems.append(exc)
    for turn in range(15):
        threads = [threading.Thread(target=save, args=(f"clash:{turn}",)) for _ in range(8)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert cache.get(f"clash:{turn}") == {"days": 3}
    assert problems == []
