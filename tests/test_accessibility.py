"""Checks a machine can do. A person should still try a screen reader."""
import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

CSS = (Path(__file__).resolve().parents[1] / "app/static/style.css").read_text()
PALETTES = {name: dict(re.findall(r"--([a-z-]+): (#[0-9a-f]{6});", CSS.split(start, 1)[1].split("}", 1)[0]))
          for name, start in {"screen": "\n:root {", "print": "\n  :root {"}.items()}


def contrast(a: str, b: str) -> float:
    def light(c):
        parts = [int(c[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        r, g, b = (x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in parts)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    hi, lo = sorted((light(a), light(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


@pytest.mark.parametrize("palette", PALETTES)
def test_text_contrast_meets_wcag_aa(palette):
    c = PALETTES[palette]
    assert set(c) == set(PALETTES["screen"]), "the printed page needs every colour too"
    for text in ("ink", "soft", "high", "warn"):
        for paper in ("paper", "sheet"):
            assert contrast(c[text], c[paper]) >= 4.5, (text, paper)
    for text, paper in (("paper", "ink"), ("paper", "soft"), ("paper", "high"), ("ink", "track"), ("soft", "track")):
        assert contrast(c[text], c[paper]) >= 4.5, f"button words: {text} on {paper}"


@pytest.mark.parametrize("palette", PALETTES)
def test_borders_and_drawings_are_visible(palette):
    c = PALETTES[palette]
    for part in ("rule", "calm", "warn", "high", "ink"):
        for paper in ("paper", "sheet"):
            assert contrast(c[part], c[paper]) >= 3, (part, paper)


def test_every_colour_comes_from_a_palette():
    rules = re.sub(r"(?s)\n(?:  )?:root \{.*?\}", "", CSS)
    # The one exception: the authenticator QR code needs a white edge to scan.
    assert re.findall(r"#[0-9a-fA-F]{3,8}\b(?=[;\s])", rules) == ["#ffffff"]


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
    html_tag = dict(page.tags)["html"]
    assert html_tag["lang"] in ("en", "hi")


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
