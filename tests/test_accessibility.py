"""Checks a machine can do. A person should still try a screen reader (see LAUNCH.md)."""
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

CSS = (Path(__file__).resolve().parents[1] / "app/static/style.css").read_text()
COLOURS = dict(re.findall(r"--([a-z-]+): (#[0-9a-f]{6});", CSS))


def contrast(a: str, b: str) -> float:
    def light(c):
        parts = [int(c[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b = (x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in parts)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    hi, lo = sorted((light(a), light(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


@pytest.mark.parametrize("text", ["ink", "soft", "green", "green-dark", "red", "amber"])
@pytest.mark.parametrize("paper", ["#fbfaf6", "#ffffff", "#eeede4"])
def test_text_contrast_meets_wcag_aa(text, paper):
    assert contrast(COLOURS[text], paper) >= 4.5


def test_borders_of_form_fields_are_visible():
    assert contrast(COLOURS["rule"], "#ffffff") >= 3 and contrast("#ffffff", COLOURS["green"]) >= 4.5


class Page(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.tags, self.ids, self.label_for, self.inside_label, self.fields, self.levels = [], [], set(), 0, [], []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append((tag, a))
        if "id" in a:
            self.ids.append(a["id"])
        if tag == "label":
            self.inside_label += "for" not in a
            self.label_for.add(a.get("for"))
        if tag in ("input", "textarea", "select") and a.get("type") != "hidden":
            self.fields.append((a, bool(self.inside_label)))
        if re.fullmatch(r"h[1-6]", tag):
            self.levels.append(int(tag[1]))

    def handle_endtag(self, tag):
        if tag == "label" and self.inside_label:
            self.inside_label -= 1


def check(html):
    page = Page(html)
    assert len(page.ids) == len(set(page.ids)), "ids must be unique"
    for field, wrapped in page.fields:
        assert wrapped or field.get("id") in page.label_for or "aria-label" in field, field
    assert page.levels[0] == 1 and all(b - a <= 1 for a, b in zip(page.levels, page.levels[1:])), page.levels
    for tag, a in page.tags:
        assert tag != "th" or "scope" in a
        assert tag != "img" or a.get("alt")
        assert int(a.get("tabindex", 0)) <= 0
        for ref in ("aria-labelledby", "aria-describedby"):
            assert all(i in page.ids for i in a.get(ref, "").split()), a
    assert ("html", {"lang": "en"}) in page.tags or ("html", {"lang": "hi"}) in page.tags


@pytest.mark.parametrize("path", ["/", "/about", "/privacy", "/api-docs", "/account", "/history"])
def test_structure_of_pages(client, path):
    check(client.get(path).text)


def test_structure_of_results(client, lists, registry):
    for sent in ("https://listed.example/login", "https://www.wikipedia.org/", "Your account will be blocked, share the OTP at https://odd-shop.com",
                 "https://a-shop.com/\nhttps://b-shop.com/"):
        check(client.post("/check", data={"text": sent}).text)


def test_structure_of_the_account_page(client, login):
    login(keep_history=True)
    client.post("/account/keys", data={"name": "laptop", "form": "form-token"})
    check(client.get("/account").text)


def test_risk_is_never_shown_by_colour_alone(client, lists):
    assert "High risk" in client.post("/check", data={"text": "https://listed.example/login"}).text


def test_no_motion_and_visible_focus():
    assert not re.search(r"animation|transition|@keyframes", CSS) and ":focus-visible" in CSS and "gradient" not in CSS
