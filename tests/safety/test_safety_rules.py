"""One section for each safety rule in the brief. If one of these fails, don't publish."""
import ast
import io
import logging
import re
from pathlib import Path

import httpx
import pytest
import qrcode
from sqlalchemy import text

from app import scan
from app.checks.urltools import defang, parse
from app.db import engine
from app.lookups import http

ROOT = Path(__file__).resolve().parents[2]
SECRET = "zebra-quartz-9917"                 # a marker we can search for afterwards
SUBMITTED = [
    "https://mybannk-login.example/verify?token=abc#top", "http://user:pass@evil.example/", "http://93.184.216.34/login",
    "http://2130706433/", "http://[2001:db8::1]/x", "bit.ly/abc123", "https://xn--pytm-0ve.example/", "https://sub.evil-site.co.in/a?b=c",
    "http://169.254.169.254/latest/meta-data/", "http://localhost.evil.example:8080/", "https://evil-target.com/redirect?to=https://other-target.net/"]
MESSAGE = ("From: Bank <alerts@evil-target.com>\nReply-To: x@other-target.net\nSubject: Urgent\nContent-Type: text/html\n\n"
           "<p>Dear customer " + SECRET + ", your account will be blocked. <a href='https://evil-target.com/kyc?id=7'>https://www.onlinesbi.sbi</a>"
           "<img src='https://tracker-target.org/pixel.gif'><script>alert(1)</script><iframe src='https://frame-target.org/'></iframe></p>")


def qr_png(words: str) -> bytes:
    out = io.BytesIO()
    qrcode.make(words).save(out, format="PNG")
    return out.getvalue()


def every_scan(client):
    """Put hostile input through every way into the site."""
    pages = [client.post("/check", data={"text": u}) for u in SUBMITTED]
    pages.append(client.post("/check", data={"text": MESSAGE}))
    pages.append(client.post("/check", data={"text": "Pay now at https://evil-target.com/pay or www.other-target.net"}))
    pages.append(client.post("/check/bulk", data={"urls": "\n".join(SUBMITTED)}))
    pages.append(client.post("/check/bulk", files={"file": ("a.csv", "url\n" + "\n".join(SUBMITTED[:5]), "text/csv")}))
    pages.append(client.post("/check/file", files={"file": ("mail.eml", MESSAGE.encode(), "message/rfc822")}))
    pages.append(client.post("/check/file", files={"file": ("invoice.pdf.exe", b"MZ" + SECRET.encode(), "application/pdf")}))
    pages.append(client.post("/check/qr", files={"image": ("q.png", qr_png("https://evil-target.com/qr"), "image/png")}))
    assert all(p.status_code == 200 for p in pages), [p.status_code for p in pages]
    return pages


# --- Rule 1: never open a submitted URL ---------------------------------------

def test_rule1_no_request_or_dns_lookup_ever_goes_to_a_submitted_address(client, network, registry, settings):
    settings(scans_per_minute=1000, safe_browsing_key="test-key")
    network.answers["safebrowsing.googleapis.com"] = lambda r: httpx.Response(200, json={})
    every_scan(client)
    assert network.requests, "the lookups should have run, or this test proves nothing"
    for request in network.requests:
        assert request.url.host in http.allowed_hosts()
        assert not any(bad in request.url.host for bad in ("target", "evil", "mybannk", "bit.ly"))
    assert network.dns == [] and network.connections == []


def test_rule1_with_the_real_network_code_only_listed_hosts_are_looked_up(monkeypatch, network):
    """The same check without the stand-in client: watch the operating system's DNS calls."""
    monkeypatch.setattr(http, "client", http_client_original)
    for u in SUBMITTED:
        scan.scan_url(u)
    scan.scan_message(MESSAGE)
    assert network.dns, "the real client should have tried to look up a registry"
    names = {h.decode() if isinstance(h, bytes) else h for h in network.dns}
    assert names <= http.allowed_hosts()
    assert network.connections == []


http_client_original = http.client


def test_rule1_other_hosts_are_refused_and_redirects_are_not_followed(network):
    for url in ("https://evil-target.com/", "http://safebrowsing.googleapis.com/", "https://safebrowsing.googleapis.com.evil-target.com/",
                "https://safebrowsing.googleapis.com@evil-target.com/", "file:///etc/passwd"):
        with pytest.raises(http.NotAllowed):
            http.call("GET", url)
    network.answers["safebrowsing.googleapis.com"] = lambda r: httpx.Response(302, headers={"location": "https://evil-target.com/"})
    assert http.call("GET", "https://safebrowsing.googleapis.com/x").status_code == 302
    assert [r.url.host for r in network.requests] == ["safebrowsing.googleapis.com"]


def test_rule1_only_one_file_in_the_app_can_open_a_connection():
    networking = {"socket", "requests", "urllib.request", "http.client", "aiohttp", "httpx", "urllib3", "ftplib", "smtplib",
                  "subprocess", "webbrowser", "selenium", "playwright", "dns", "asyncio.subprocess"}
    users = {}
    for path in (ROOT / "app").rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""] if isinstance(node, ast.ImportFrom) and not node.level else []
            for n in names:
                if n in networking or n.split(".")[0] in networking - {"http.client"}:
                    users.setdefault(str(path.relative_to(ROOT)), set()).add(n)
    assert users == {"app/lookups/http.py": {"httpx"}}


def test_rule1_the_browser_never_contacts_it_either(client, registry, settings):
    settings(scans_per_minute=1000)
    for page in every_scan(client):
        policy = page.headers["content-security-policy"]
        assert "default-src 'none'" in policy and "connect-src 'self'" in policy and "img-src 'self'" in policy
        assert page.headers["x-dns-prefetch-control"] == "off"
        assert not re.search(r'rel="(?:preconnect|dns-prefetch|preload|prefetch|prerender)', page.text)
        for address in re.findall(r'(?:src|href|action|poster|srcset|formaction|ping)="([^"]*)"', page.text):
            assert address.startswith(("/", "#")), address
    script = (ROOT / "app/static/app.js").read_text()
    assert re.findall(r"fetch\(([^,]+),", script) == ["form.action", "form.action"]
    assert "window.open" not in script and "sendBeacon" not in script and "XMLHttpRequest" not in script


# --- Rule 2: never make it clickable ------------------------------------------

def test_rule2_submitted_addresses_are_only_shown_defanged(client, registry, settings):
    settings(scans_per_minute=1000)
    for page in every_scan(client):
        shown = page.text.split('id="result"')[1]
        shown = re.sub(r'value="[^"]*"', "", shown)
        assert not re.search(r"https?://", shown)
        assert "evil-target.com" not in shown and "mybannk-login.example" not in shown
        assert "visit" not in shown.lower()


def test_rule2_defang_leaves_nothing_a_program_would_turn_into_a_link():
    for u in SUBMITTED + ["https://a.example/http://b.example/?u=https://c.example", "http://a.example/www.b.example"]:
        shown = defang(parse(u))
        assert "http" not in shown.lower().replace("hxxp", "") and "[.]" in shown or "[:]" in shown
        assert not re.search(r"https?://|www\.\w|\w\.(?:com|example|net)\b", shown)


def test_rule2_reports_contain_no_links(registry):
    from app.report import make_csv, make_pdf
    results = [scan.scan_url(u) for u in SUBMITTED[:3]]
    pdf = make_pdf(results, "en")
    assert b"/URI" not in pdf and b"/Link" not in pdf
    assert b"http://" not in make_csv(results, "en") and b"https://" not in make_csv(results, "en")


# --- Rule 3: all input is hostile ---------------------------------------------

def test_rule3_everything_is_escaped(client, registry):
    nasty = '"><img src=x onerror=alert(1)><script>alert(2)</script>'
    pages = [client.post("/check", data={"text": f"https://a.example/{nasty}".replace(" ", "")}),
             client.post("/check", data={"text": f"Hello {nasty} https://b.example/<svg/onload=alert(3)>"}),
             client.post("/check/file", files={"file": (f"{nasty}.txt", b"hello", "text/plain")}),
             client.post("/check", data={"text": f"From: {nasty} <a@b.example>\nSubject: {nasty}\n\n{nasty}"})]
    for page in pages:
        assert page.status_code == 200
        assert "<img src=x" not in page.text and "<script>alert" not in page.text and "<svg/onload" not in page.text
        assert re.findall(r"<script[^>]*>", page.text) == ['<script src="/static/app.js" defer>']
    assert "'unsafe" not in pages[0].headers["content-security-policy"]


def test_rule3_archives_are_never_unpacked_and_nothing_is_run():
    source = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "app").rglob("*.py"))
    for word in ("import zipfile", "import tarfile", "import rarfile", "import py7zr", "shutil.unpack", "eval(", "exec(", "os.system", "pickle.load"):
        assert word not in source, word


def test_rule3_size_limits(client):
    assert client.post("/check", data={"text": "a " * 700_000}).status_code == 400
    assert client.post("/check/file", files={"file": ("a.bin", b"x" * 4_000_001)}).status_code == 413
    assert client.post("/check/file", files={"file": ("a.bin", b"x" * 6_000_000)}).status_code == 413
    assert client.post("/check/file", files={"file": ("a.eml", b"x" * 1_000_001)}).status_code == 413


# --- Rule 4: never say "safe" -------------------------------------------------

def test_rule4_nothing_tells_a_user_that_something_is_safe():
    from app.i18n import Translator

    def sentences(value):
        if isinstance(value, dict):
            for v in value.values():
                yield from sentences(v)
        elif isinstance(value, list):
            for v in value:
                yield from sentences(v)
        else:
            yield str(value)
    import yaml
    for lang, words in (("en", r"\b(safe|secure|trusted|harmless|legitimate)\b"), ("hi", "सुरक्षित|भरोसेमंद है")):
        data = yaml.safe_load((ROOT / f"app/i18n/{lang}.yaml").read_text(encoding="utf-8"))
        for s in sentences(data):
            for m in re.finditer(words, s, re.I):
                around = s[max(0, m.start() - 60):m.end() + 40]
                assert re.search(r"never|not |isn't|Safe Browsing|नहीं", around), s
    assert Translator("en")("label.none") == "No strong signs found"


# --- Rule 5: don't store emails or files --------------------------------------

def test_rule5_message_text_and_files_are_not_stored_logged_or_sent(client, network, registry, settings, caplog, capfd, login):
    login(keep_history=True)
    settings(scans_per_minute=1000)
    with caplog.at_level(logging.DEBUG):
        pages = every_scan(client)
    with engine.connect() as db:
        for (name,) in db.execute(text("SELECT name FROM sqlite_master WHERE type='table'")).all():
            rows = str(db.execute(text(f'SELECT * FROM "{name}"')).all())
            assert SECRET not in rows and "token=abc" not in rows and "Dear customer" not in rows, name
    out = capfd.readouterr()
    assert SECRET not in caplog.text + out.out + out.err
    assert "evil-target.com" not in "".join(r.getMessage() for r in caplog.records if r.name.startswith(("checker", "app")))
    for request in network.requests:
        assert SECRET not in str(request.url) and SECRET.encode() not in request.content
    assert not any(SECRET in p.text for p in pages)


def test_rule5_an_error_does_not_leak_what_was_pasted(client, monkeypatch, caplog, capfd):
    def broken(_):
        raise RuntimeError("could not read " + SECRET)
    monkeypatch.setattr(scan, "scan_anything", broken)
    page = client.post("/check", data={"text": "hello there " + SECRET})
    out = capfd.readouterr()
    assert page.status_code == 500 and SECRET not in page.text + caplog.text + out.out + out.err


# --- Rule 6: limit what is shared ---------------------------------------------

def test_rule6_lookups_get_no_path_query_fragment_or_password(network, registry, settings):
    settings(safe_browsing_key="test-key")
    network.answers["safebrowsing.googleapis.com"] = lambda r: httpx.Response(200, json={})
    result = scan.scan_url("https://user:hunter2@login.some-shop.com/private/path?session=s3cret#frag")
    sent = " ".join(str(r.url) for r in network.requests)
    for private in ("hunter2", "user", "private", "s3cret", "session", "frag", "login."):
        assert private not in sent, private
    assert any(str(r.url).endswith("/domain/some-shop.com") for r in network.requests)
    assert result["services"] == ["rdap", "safe_browsing"]
    assert parse("https://user:hunter2@a.example/p?q=1#f").for_lookup == "https://a.example/p"


def test_rule6_users_are_told_which_services_were_asked(client, registry):
    page = client.post("/check", data={"text": "https://some-shop.com/"})
    assert "Outside services asked: Domain registry (RDAP)" in re.sub(r"\s+", " ", page.text)
    assert "registry" in client.get("/").text and client.get("/privacy").status_code == 200


# --- Rule 7: prevent abuse ----------------------------------------------------

def test_rule7_rate_limits(client, registry, settings):
    settings(scans_per_minute=3)
    codes = [client.post("/check", data={"text": "https://a.example/"}).status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]


def test_rule7_a_visitor_cannot_dodge_the_limit_by_faking_headers(client, settings):
    settings(scans_per_minute=1)
    one = client.post("/check", data={"text": "https://a.example/"}, headers={"X-Forwarded-For": "1.1.1.1"})
    two = client.post("/check", data={"text": "https://a.example/"}, headers={"X-Forwarded-For": "2.2.2.2"})
    assert (one.status_code, two.status_code) == (200, 429)


def test_rule7_production_needs_https_and_a_real_secret():
    from app.config import Settings
    for bad in ({"public_url": "https://a.example"}, {"secret_key": "x" * 40, "public_url": "http://a.example"}):
        with pytest.raises(RuntimeError):
            Settings(**({"environment": "production", "secret_key": "local-development-only"} | bad)).check()
    Settings(environment="production", secret_key="x" * 40, public_url="https://a.example").check()


def test_rule7_keys_never_reach_the_browser(client, settings, registry):
    settings(safe_browsing_key="SB-KEY-123", google_client_secret="G-SECRET-456", google_client_id="gid")
    for path in ("/", "/about", "/privacy", "/account", "/api-docs", "/static/app.js"):
        body = client.get(path).text
        assert "SB-KEY-123" not in body and "G-SECRET-456" not in body


def test_rule7_other_sites_cannot_post_our_forms(client):
    page = client.post("/check", data={"text": "https://a.example/"}, headers={"Origin": "https://evil.example"})
    assert page.status_code == 403


# --- Rule 8: datasets are text only -------------------------------------------

def test_rule8_training_code_only_downloads_from_dataset_hosts():
    """No dataset row may become a request. Only three files may use the network."""
    users = {p.name for p in (ROOT / "ml").glob("*.py") if re.search(r"^\s*(import|from) (urllib\.request|httpx|requests|socket)", p.read_text(), re.M)}
    assert users <= {"download.py", "commoncrawl.py", "loginpages.py", "hindi_sms.py"}
    for name in ("prepare_urls.py", "prepare_emails.py", "train.py", "tune.py", "evaluate.py", "scoring.py"):
        assert "urlopen" not in (ROOT / "ml" / name).read_text()


def test_rule8_demos_use_reserved_domains():
    page = (ROOT / "app/templates/scan.html").read_text()
    links = re.findall(r"https?://([^/\s\"<]+)", page)
    assert links and all(h.endswith(".example") for h in links)
