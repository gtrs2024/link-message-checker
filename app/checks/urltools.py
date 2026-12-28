"""Read a URL as text. Nothing in this file can open a connection.

`parse()` turns whatever was pasted into a ParsedURL, or raises BadURL with a
reason the user can act on. `defang()` is the only way a submitted URL is ever
shown.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote, urlsplit

import idna
from publicsuffixlist import PublicSuffixList

ALLOWED_SCHEMES = {"http", "https"}
# Characters that can hide or reorder text on screen.
INVISIBLE = re.compile("[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]")
DOTS = re.compile("[\u3002\uff0e\uff61]")          # other scripts' full stops, which browsers treat as "."
SCHEME = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):(.*)$", re.S)


class BadURL(ValueError):
    """The text can't be read as a web address. `code` picks the message."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ParsedURL:
    original: str            # cleaned text, never shown without defang()
    scheme: str
    host: str                # lower case, punycode
    host_unicode: str        # what a person would see in the address bar
    port: int | None
    path: str
    query: str
    fragment: str
    has_userinfo: bool
    is_ip: bool
    registered_domain: str   # e.g. mybannk.co.in   ("" for an IP address)
    subdomain: str
    suffix: str
    hidden_characters: bool

    @property
    def for_lookup(self) -> str:
        """The URL without query, fragment, username or password (safety rule 6)."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        port = f":{self.port}" if self.port else ""
        return f"{self.scheme}://{host}{port}{self.path or '/'}"


@lru_cache(maxsize=1)
def suffix_list() -> PublicSuffixList:
    # accept_unknown=True treats ".example" and new endings as ordinary suffixes.
    return PublicSuffixList(accept_unknown=True)


def refang(text: str) -> str:
    """Undo common defanging, so a link copied from a security notice still works."""
    text = re.sub(r"^h(xx|\*\*|tt)p(s?)(?=\s*(?::|\[:\]))", r"http\2", text, flags=re.I)
    return (text.replace("[:]//", "://").replace("[://]", "://").replace("[.]", ".")
            .replace("(.)", ".").replace("[dot]", "."))


def _ip(host: str):
    """Recognise IP addresses, including the odd spellings browsers accept
    (decimal 2130706433, hex 0x7f.1, octal 0177.0.0.1)."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(re.fullmatch(r"0[xX][0-9a-fA-F]*|[0-9]+", p) for p in parts):
        return None
    try:
        nums = [int(p, 16) if p[:2].lower() == "0x" and len(p) > 2
                else int(p, 8) if len(p) > 1 and p[0] == "0" else int(p) for p in parts]
        if any(n > 255 for n in nums[:-1]) or nums[-1] >= 256 ** (5 - len(nums)):
            return None
        value = nums[-1] + sum(n << (8 * (3 - i)) for i, n in enumerate(nums[:-1]))
        return ipaddress.IPv4Address(value)
    except ValueError:
        return None


def parse(raw: str, max_length: int = 2048) -> ParsedURL:
    if not isinstance(raw, str):
        raise BadURL("not_url")
    text = raw.strip().strip("<>\"'`").strip()
    if not text:
        raise BadURL("empty")
    if len(text) > max_length:
        raise BadURL("too_long")
    hidden = bool(INVISIBLE.search(text))
    text = refang(INVISIBLE.sub("", text))
    if re.search(r"\s", text):
        raise BadURL("spaces")

    match = SCHEME.match(text)
    if match and re.match(r"^\d{1,5}(?:[/?#]|$)", match[2]):
        match = None                                # "host:8080/path" - a port, not a scheme
    if match:
        if match[1].lower() not in ALLOWED_SCHEMES:
            raise BadURL("scheme")
        text = f"{match[1].lower()}://" + match[2].lstrip("/\\")
    else:
        text = "http://" + text.lstrip("/\\")

    # Browsers read "\" as "/" before the query, so do the same.
    head, mark, tail = re.match(r"([^?#]*)([?#]?)(.*)", text, re.S).groups()
    text = head.replace("\\", "/") + mark + tail
    try:
        parts = urlsplit(text)
        port = parts.port
        host = parts.hostname or ""
    except ValueError:
        raise BadURL("not_url") from None

    host = DOTS.sub(".", unquote(host)).strip(".").lower()
    if not host or len(host) > 253:
        raise BadURL("not_url")

    ip = _ip(host)
    if ip is not None:
        ascii_host = unicode_host = str(ip)
        registered = subdomain = suffix = ""
    else:
        ascii_host, unicode_host = _names(host)
        if "." not in ascii_host:
            raise BadURL("no_domain")
        psl = suffix_list()
        registered = psl.privatesuffix(ascii_host) or ascii_host
        suffix = psl.publicsuffix(ascii_host) or ""
        subdomain = ascii_host[: -len(registered)].rstrip(".") if ascii_host != registered else ""

    default = {"http": 80, "https": 443}[parts.scheme]
    return ParsedURL(
        original=text, scheme=parts.scheme, host=ascii_host, host_unicode=unicode_host,
        port=None if port in (None, default) else port, path=parts.path, query=parts.query,
        fragment=parts.fragment, has_userinfo="@" in parts.netloc, is_ip=ip is not None,
        registered_domain=registered, subdomain=subdomain, suffix=suffix, hidden_characters=hidden)


def _names(host: str) -> tuple[str, str]:
    try:
        ascii_host = idna.encode(host, uts46=True).decode() if not host.isascii() else host
    except (idna.IDNAError, UnicodeError):
        raise BadURL("not_url") from None
    if not re.fullmatch(r"[a-z0-9_\-.]+", ascii_host) or ".." in ascii_host:
        raise BadURL("not_url")
    if any(len(label) > 63 for label in ascii_host.split(".")):
        raise BadURL("not_url")
    shown = []
    for label in ascii_host.split("."):
        try:
            shown.append(idna.decode(label) if label.startswith("xn--") else label)
        except (idna.IDNAError, UnicodeError):
            shown.append(label)
    return ascii_host, ".".join(shown)


def defang_host(host: str) -> str:
    return host.replace(".", "[.]").replace(":", "[:]")


def defang_parts(url: ParsedURL, keep_query: bool = True, limit: int = 300) -> list[list[str]]:
    """The same text as defang(), in pieces: [kind, text]. The kinds are scheme,
    sub (before the registered domain), domain, port and page."""
    rest = url.path + (f"?{url.query}" if keep_query and url.query else "")
    rest = INVISIBLE.sub("", rest).replace("://", "[:]//").replace("www.", "www[.]")
    rest = re.sub(r"(?<=\w)\.(?=\w)", "[.]", rest)
    out = [["scheme", url.scheme.replace("tt", "xx") + "://"],
           ["sub", defang_host(url.subdomain) + "[.]" if url.subdomain else ""],
           ["domain", defang_host(url.registered_domain or url.host)],
           ["port", f"[:]{url.port}" if url.port else ""], ["page", rest]]
    left = limit - 1 if sum(len(text) for _, text in out) > limit else None
    if left is not None:                         # cut the end off, and show that something is missing
        for piece in out:
            keep = piece[1][:left]
            left -= len(keep)
            piece[1] = keep
        next(p for p in reversed(out) if p[1])[1] += "…"
    return [p for p in out if p[1]]


def defang(url: ParsedURL, keep_query: bool = True, limit: int = 300) -> str:
    """hxxps://mybannk-login[.]example/path - text that nothing will turn into a link.

    The username part is always dropped, because it exists to mislead.
    Non-ASCII hosts are shown in punycode, so lookalike letters can't hide.
    """
    return "".join(text for _, text in defang_parts(url, keep_query, limit))


def defanged_domain(url: ParsedURL) -> str:
    return defang_host(url.registered_domain or url.host)


# --- finding links inside text -------------------------------------------------

TEXT_URL = re.compile(
    r"""(?ix)\b(?:
        h(?:tt|xx)ps?(?:://|\[:\]//|\[://\]) [^\s<>"'`{}|\\^]+
      | www\d{0,3}(?:\.|\[\.\]) [^\s<>"'`{}|\\^]+
      | (?<![a-z0-9\-])[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])? (?:(?:\.|\[\.\])[a-z0-9\-]{1,63}){0,8}
        (?:\.|\[\.\])(?:com|net|org|in|co|info|xyz|top|online|site|shop|club|live|app|link|click|
           icu|vip|buzz|cc|ly|me|io|gd|gl|tk|ml|ga|cf|gq|ru|cn|bank|store|website|space|pro|biz|example)
        (?:/[^\s<>"'`{}|\\^]*|\b)
    )""")


def find_urls(text: str, limit: int = 200) -> list[str]:
    """Web addresses inside free text, in order, without repeats."""
    found: dict[str, None] = {}
    for m in TEXT_URL.finditer(text):
        if m.start() and text[m.start() - 1] == "@":      # the domain of an email address
            continue
        candidate = m.group().rstrip(".,;:!?)]}'\"*।")
        if "@" in candidate and "://" not in candidate and "/" not in candidate:
            continue
        found.setdefault(candidate)
        if len(found) >= limit:
            break
    return list(found)
