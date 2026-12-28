"""Input built to be slow. Each must finish quickly, or one visitor could stall the site."""
import time

import pytest

from app import scan
from app.checks.urltools import find_urls

MB = 1_000_000
CASES = {
    "dashes": "a-" * (MB // 2), "dots": "a." * (MB // 2), "at signs": "@" * MB, "digits": "1" * MB, "spaces": " " * (MB - 1) + "a",
    "verify": "verify " * (MB // 7), "account": "account " * (MB // 8), "brackets": "<a href=" * (MB // 8), "tags": "<div>" * (MB // 5),
    "links": "https://a.example/ " * (MB // 19), "one long link": "https://" + "a" * (MB - 9), "hindi": "खाता " * (MB // 15),
    "advice": "never share your otp " * (MB // 21), "many links": " ".join(f"https://a{i}.example/x" for i in range(30_000)),
    "comments": "<!-- >" * (MB // 6), "quotes": "<a href='>" * (MB // 10), "end tags": "</a " * (MB // 4), "declarations": "<![CDATA[ >" * (MB // 11),
    "processing": "<? >" * (MB // 4), "references": "<p>" + "&#" * (MB // 2), "scripts": "<script>" * (MB // 8), "attributes": "<a " + "x=\"1\" " * (MB // 6) + ">",
    "boundaries": "Content-Type: multipart/mixed; boundary=x\n\n" + "--x\n\n" * (MB // 6),
    "nested": "".join(f"Content-Type: multipart/mixed; boundary=b{i}\n\n--b{i}\n" for i in range(5000)),
    "headers": "Received: x\n" * (MB // 13) + "\nhi", "authentication": "Authentication-Results: " + "spf=" * (MB // 5) + "\n\nhi",
    "encoded words": "Subject: " + "=?utf-8?q?a?= " * (MB // 16) + "\n\nhi", "entities": "<p>" + "&amp;" * (MB // 6)}


@pytest.mark.parametrize("name", CASES)
def test_slow_input(name):
    start = time.perf_counter()
    try:
        scan.scan_message(CASES[name])
    except scan.NothingToScan:
        pass
    assert time.perf_counter() - start < 4, name


def test_finding_links_in_dense_text():
    start = time.perf_counter()
    find_urls("a.b-c." * 150_000)
    assert time.perf_counter() - start < 3
