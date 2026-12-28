"""Reading addresses, brand imitation, and the address score."""
import pytest

from app.checks.brands import check_brands, edit_distance, is_official, skeleton
from app.checks.url_check import check_address, rules
from app.checks.urltools import BadURL, defang, find_urls, parse


@pytest.mark.parametrize("text, registered, host", [
    ("https://login.mybannk.co.in/a", "mybannk.co.in", "login.mybannk.co.in"),
    ("mybannk-login.example", "mybannk-login.example", "mybannk-login.example"),
    ("HTTP://WWW.Shop.Example:80/", "shop.example", "www.shop.example"),
    ("hxxps://a[.]b[.]example/x", "b.example", "a.b.example"),
    ("https://user:pw@real.example\\@fake.example/", "real.example", "real.example"),
    ("https:/\\/shop.example/x", "shop.example", "shop.example"),
    ("https://example。com/", "example.com", "example.com"),
    ("https://me.github.io/x", "me.github.io", "me.github.io"),
    ("shop.example:8080/path", "shop.example", "shop.example")])
def test_registered_domain(text, registered, host):
    p = parse(text)
    assert (p.registered_domain, p.host) == (registered, host)


@pytest.mark.parametrize("text", ["http://127.0.0.1/", "http://2130706433/", "http://0x7f.1/", "http://0177.0.0.1/"])
def test_disguised_ip_addresses(text):
    p = parse(text)
    assert p.is_ip and p.host == "127.0.0.1"


@pytest.mark.parametrize("text, code", [
    ("", "empty"), ("   ", "empty"), ("hello", "no_domain"), ("hello world", "spaces"), ("javascript:alert(1)", "scheme"),
    ("data:text/html,x", "scheme"), ("ftp://a.example/", "scheme"), ("https://" + "a" * 3000, "too_long"),
    ("https://[::1", "not_url"), ("https://a..b.example", "not_url"), ("http://a.example:99999/", "not_url")])
def test_unreadable_addresses(text, code):
    with pytest.raises(BadURL) as error:
        parse(text)
    assert error.value.code == code


def test_defang():
    assert defang(parse("https://mybannk-login.example/a?b=1")) == "hxxps://mybannk-login[.]example/a?b=1"
    assert defang(parse("https://bank.example@evil.example/")) == "hxxps://evil[.]example/"
    assert "xn--" in defang(parse("https://pаytm.example/"))          # a Cyrillic letter


def test_find_urls():
    text = "Go to https://a.example/x, or www.b.example. Mail me@c.example. (see d.com/y) 3.5 e.g. ok"
    assert find_urls(text) == ["https://a.example/x", "www.b.example", "d.com/y"]


@pytest.mark.parametrize("text, code", [
    ("https://paytrn.com/", "brand_lookalike"), ("https://pаytm.com/", "brand_lookalike"), ("https://hdfcbank.xyz/", "brand_other_ending"),
    ("https://hdfcbank-kyc.com/", "brand_in_domain"), ("https://onlinesbi.sbi.evil.example/", "brand_in_subdomain"),
    ("https://evil.example/hdfcbank/login", "brand_in_path")])
def test_brand_imitation(text, code):
    assert code in [f.code for f in check_brands(parse(text))]


@pytest.mark.parametrize("text", ["https://netbanking.hdfcbank.com/netbanking/", "https://www.onlinesbi.sbi/", "https://some-shop.example/",
                                  "https://pineapple.example/", "https://www.sbi.bank.in/"])
def test_no_false_brand_alarm(text):
    assert check_brands(parse(text)) == []


def test_official_domains():
    assert is_official(parse("https://netbanking.hdfcbank.com/")) and not is_official(parse("https://hdfcbank.com.evil.example/"))


def test_letters_that_look_alike():
    assert skeleton("p4ytm") == skeleton("paytrn") == skeleton("pаytm") == skeleton("paytm")
    assert (edit_distance("paytm", "paytn"), edit_distance("paytm", "patym"), edit_distance("abc", "xyz")) == (1, 1, 3)


def codes(text):
    return {f.code for f in rules(parse(text))}


def test_readable_rules():
    assert "at_sign" in codes("https://bank@evil.example/")
    assert "ip_host" in codes("http://93.184.216.34/")
    assert "shortener" in codes("https://bit.ly/x")
    assert "odd_port" in codes("http://a.example:8081/")
    assert "many_subdomains" in codes("https://a.b.c.d.example/")
    assert "hidden_characters" in codes("https://a\u200b.example/")
    assert codes("https://example.com/") == set()


def test_scores_go_the_right_way():
    risky, _ = check_address(parse("http://secure-login-verify-account.kyc-update.xyz/hdfc/login.php?id=8837"))
    plain, found = check_address(parse("https://www.wikipedia.org/wiki/India"))
    assert risky > 0.6 > 0.2 > plain
    assert [f.code for f in found] == ["address_clear"]


def test_a_missing_model_is_a_failure_not_a_good_sign(monkeypatch):
    from app.checks import url_check
    monkeypatch.setattr(url_check, "load_model", lambda: None)
    value, found = check_address(parse("https://shop.example/"))
    assert value is None and found[-1].status == "failed"
