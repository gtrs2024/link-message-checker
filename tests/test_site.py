"""Pages, reports, wrong-result reports, bulk checks, the API and clean-up."""
import csv
import datetime as dt
import io
import re

import pytest
from pypdf import PdfReader
from sqlalchemy import func, select

from app import scan
from app.config import get_settings
from app.db import session
from app.i18n import words
from app.models import ApiKey, LookupCache, RateCounter, User, WrongResult, now
from app.report import make_csv, make_pdf, safe_cell
from app.security import hash_key, read_result, sign_result

PAGES = ["/", "/about", "/privacy", "/api-docs", "/account", "/history", "/link"]


@pytest.mark.parametrize("path", PAGES)
@pytest.mark.parametrize("lang", ["en", "hi"])
def test_pages_open_in_both_languages(client, path, lang, monkeypatch):
    monkeypatch.setattr("app.web.SITE_LANGUAGE", lang)
    page = client.get(path)
    assert page.status_code == 200 and f'<html lang="{lang}">' in page.text
    assert page.headers["cache-control"] == "no-store"
    assert not re.search(r">\s*(scan|result|about|privacy|api|error|finding|account|gmail)\.[a-z_]+\s*<", page.text), "a text key is missing"
    assert page.text.count("<h1>") == 1


def keys(node, before=""):
    if isinstance(node, dict):
        return {k for name, v in node.items() for k in keys(v, f"{before}{name}.")}
    return {before + (str(len(node)) if isinstance(node, list) else "")}


def test_both_languages_have_the_same_text():
    assert keys(words("en")) == keys(words("hi"))


def test_both_languages_use_the_same_blanks():
    def blanks(node, before=""):
        if isinstance(node, dict):
            return {k: v for n, x in node.items() for k, v in blanks(x, f"{before}{n}.").items()}
        return {before: sorted(set(re.findall(r"\{(\w+)\}", str(node))))}
    en, hi = blanks(words("en")), blanks(words("hi"))
    assert {k: v for k, v in en.items() if hi[k] != v} == {}


def test_the_site_is_in_english_whatever_the_browser_asks_for(client):
    client.cookies.set("lang", "hi")                     # left over from when the site had a language link
    page = client.get("/", headers={"Accept-Language": "hi-IN,hi;q=0.9"})
    assert '<html lang="en">' in page.text and "हिन्दी" not in page.text
    assert client.get("/language/hi").status_code == 404


def test_the_menu_holds_only_what_a_visitor_can_use(client, login):
    menu = client.get("/").text.split("<nav", 1)[1].split("</nav>", 1)[0]
    assert re.findall(r'href="([^"]+)"', menu) == ["/", "/about", "/privacy"]
    assert client.get("/api-docs").status_code == 200    # still there for anyone with the address
    login()
    menu = client.get("/").text.split("<nav", 1)[1].split("</nav>", 1)[0]
    assert "/account" in menu and "/history" in menu     # so people can still sign out and delete their data


def test_result_page_and_the_steps_after_a_click(client, lists, registry):
    page = client.post("/check", data={"text": "https://listed.example/login"}).text
    assert "High risk" in page and "1930" in page and "cybercrime.gov.in" in page
    calm = client.post("/check", data={"text": "https://www.wikipedia.org/"}).text
    assert "No strong signs found" in calm and "can miss things" in calm and 'id="clicked-title"' not in calm


def test_problem_messages(client):
    assert "Paste or choose something first" in client.post("/check", data={"text": " "}).text
    piece = client.post("/check", data={"text": "hello"}, headers={"X-Fragment": "1"})
    assert piece.status_code == 400 and piece.text.startswith('<p class="message problem"')
    assert client.get("/nowhere").status_code == 404


def test_several_links_in_the_main_box_become_a_list(client, registry):
    page = client.post("/check", data={"text": "https://a-shop.com/\nhttps://b-shop.com/\n"}).text
    assert "Results for 2 links" in page


def test_bulk(client, registry):
    text = "\n".join(f"https://shop{i}.com/" for i in range(50))
    assert "Results for 50 links" in client.post("/check/bulk", data={"urls": text}).text
    assert client.post("/check/bulk", data={"urls": text + "\nhttps://one-more.com"}).status_code == 400
    page = client.post("/check/bulk", files={"file": ("a.csv", "name,URL\nx,https://c-shop.com/\ny,not a link\n", "text/csv")}).text
    assert "c-shop[.]com" in page and "1 not readable" in page
    assert client.post("/check/bulk", files={"file": ("a.csv", b"\xff\xfe\x00bad", "text/csv")}).status_code == 400


# --- reports -------------------------------------------------------------------

def token_from(page: str) -> str:
    return re.search(r'name="token" value="([^"]+)"', page)[1]


def pdf_text(data: bytes) -> str:
    return " ".join(p.extract_text() for p in PdfReader(io.BytesIO(data)).pages).replace("\u200b", "")


def test_pdf_for_every_kind_of_result(client, registry):
    mail = ("From: a@sender.example\nSubject: Hi\n\nDear customer, verify your account at https://my-odd-shop.com/verify now. Private-words-here.")
    for path, sent in (("/check", {"data": {"text": "https://some-shop.com/x"}}), ("/check", {"data": {"text": mail}}),
                       ("/check/file", {"files": {"file": ("a.pdf.exe", b"MZ")}})):
        page = client.post(path, **sent)
        reply = client.post("/report.pdf", data={"token": token_from(page.text)})
        assert reply.status_code == 200 and reply.content[:5] == b"%PDF-" and "attachment" in reply.headers["content-disposition"]
        text = pdf_text(reply.content)
        assert "out of 100" in text and "What each check found" in text and "Private-words-here" not in text and "http" not in text


def test_hindi_pdf(registry):
    result = scan.scan_url("https://some-shop.com/")
    data = make_pdf([result], "hi")
    assert data[:5] == b"%PDF-" and len(PdfReader(io.BytesIO(data)).pages) >= 1


def test_bulk_pdf_and_csv(client, registry):
    page = client.post("/check/bulk", data={"urls": "https://a-shop.com/\nhttps://b-shop.com/\nnot a link"}).text
    token = token_from(page)
    assert "Results for 3 links" in pdf_text(client.post("/report.pdf", data={"token": token}).content)
    table = list(csv.reader(io.StringIO(client.post("/report.csv", data={"token": token}).content.decode("utf-8-sig"))))
    assert len(table) == 4 and table[1][0] == "hxxps://a-shop[.]com/"


def test_spreadsheet_formulas_are_disarmed():
    assert [safe_cell(x)[0] for x in ("=1+1", "+1", "-1", "@a")] == ["'"] * 4
    assert b'"=' not in make_csv([{"kind": "url", "error": "not_url", "subject": {"url": ""}}], "en")


def test_a_changed_or_old_report_is_refused(client, registry, monkeypatch, settings):
    token = token_from(client.post("/check", data={"text": "https://some-shop.com/"}).text)
    assert read_result(token)["results"][0]["subject"]["domain"] == "some-shop[.]com"
    assert client.post("/report.pdf", data={"token": token[:-3] + "abc"}).status_code == 410
    settings(report_minutes=-1)
    assert client.post("/report.pdf", data={"token": token}).status_code == 410


# --- wrong-result reports ------------------------------------------------------

def count(table):
    with session() as db:
        return db.scalar(select(func.count()).select_from(table))


def test_wrong_result_needs_consent_and_stores_little(client, registry):
    token = token_from(client.post("/check", data={"text": "https://user:pw@some-shop.com/a?token=secret#x"}).text)
    assert client.post("/wrong", data={"token": token, "verdict": "genuine"}).status_code == 400 and count(WrongResult) == 0
    assert "Thank you" in client.post("/wrong", data={"token": token, "verdict": "genuine", "consent": "yes"}).text
    with session() as db:
        r = db.scalar(select(WrongResult))
        assert r.url == "hxxps://some-shop[.]com/a" and r.verdict == "genuine"


def test_wrong_result_without_a_link_stores_nothing(client):
    token = sign_result({"results": [scan.scan_message("Your account will be blocked, send the OTP to us")]})
    assert client.post("/wrong", data={"token": token, "verdict": "genuine", "consent": "yes"}).status_code == 400 and count(WrongResult) == 0


def test_old_records_are_deleted():
    from app.main import clean_up
    old = now() - dt.timedelta(days=91)
    with session() as db:
        db.add_all([WrongResult(url="a", score=1, verdict="genuine", created=old), WrongResult(url="b", score=1, verdict="genuine"),
                    LookupCache(key="k", value="1", expires=old), RateCounter(key="k", count=1, expires=old)])
    clean_up()
    assert (count(WrongResult), count(LookupCache), count(RateCounter)) == (1, 0, 0)


# --- API -----------------------------------------------------------------------

@pytest.fixture
def key():
    with session() as db:
        user = User(google_sub="s", email="a@school.example")
        db.add(user)
        db.flush()
        db.add(ApiKey(user_id=user.id, name="k", prefix="pc_test", key_hash=hash_key("pc_testkey")))
    return {"Authorization": "Bearer pc_testkey"}


def test_api_needs_a_key(client):
    for headers in ({}, {"Authorization": "Bearer nope"}, {"Authorization": "Basic pc_testkey"}):
        assert client.post("/api/v1/urls", json={"urls": ["https://a.example"]}, headers=headers).status_code == 401


def test_api_links(client, key, lists, registry):
    reply = client.post("/api/v1/urls", json={"urls": ["https://listed.example/login", "not a link"]}, headers=key).json()["results"]
    assert reply[0]["score"] >= 95 and reply[0]["label"] == "high" and reply[0]["url"] == "hxxps://listed[.]example/login"
    assert reply[1]["error"] == "spaces" and reply[1]["score"] is None
    assert all(c["text"] and "weight" not in c for c in reply[0]["checks"])


def test_api_message_in_hindi(client, key):
    reply = client.post("/api/v1/message", json={"text": "आपका खाता बंद हो जाएगा, ओटीपी साझा करें", "lang": "hi"}, headers=key).json()
    assert reply["kind"] == "email" and any(re.search("[\u0900-\u097f]", c["text"]) for c in reply["checks"])


def test_api_limits_and_errors(client, key, settings, registry):
    bad = client.post("/api/v1/urls", json={"urls": "https://private.example/secret"}, headers=key)
    assert bad.status_code == 422 and "secret" not in bad.text
    assert client.post("/api/v1/urls", json={"urls": ["https://a.example"] * 51}, headers=key).status_code == 422
    settings(api_per_day=2)
    assert client.post("/api/v1/urls", json={"urls": ["https://a.example", "https://b.example", "https://c.example"]}, headers=key).status_code == 429


def test_api_description_lists_only_the_api(client):
    assert set(client.get("/openapi.json").json()["paths"]) == {"/api/v1/urls", "/api/v1/message"}


def test_ipv6_homes_share_one_limit():
    from starlette.requests import Request

    from app.security import client_ip
    ip = lambda a: client_ip(Request({"type": "http", "headers": [], "client": (a, 1)}))            # noqa: E731
    assert ip("2001:db8:1:2::1") == ip("2001:db8:1:2:ffff::9") != ip("2001:db8:1:3::1")


def test_behind_a_proxy_only_the_last_hop_is_believed(settings):
    from starlette.requests import Request

    from app.security import client_ip
    settings(trusted_proxies=1)
    r = Request({"type": "http", "headers": [(b"x-forwarded-for", b"1.1.1.1, 9.9.9.9")], "client": ("10.0.0.1", 1)})
    assert client_ip(r) == "9.9.9.9" and get_settings().trusted_proxies == 1


def test_the_hosts_own_address_header_beats_a_faked_list(settings):
    from starlette.requests import Request

    from app.security import client_ip
    sent = [(b"x-forwarded-for", b"6.6.6.6, 10.1.1.1"), (b"cf-connecting-ip", b"9.9.9.9")]
    r = Request({"type": "http", "headers": sent, "client": ("10.0.0.1", 1)})
    assert client_ip(r) == "10.0.0.1"                     # not set up: no header is believed
    settings(client_ip_header="cf-connecting-ip")
    assert client_ip(r) == "9.9.9.9"
