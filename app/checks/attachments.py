"""Check attachments without opening them: name, double extension, real type
and hash. Archives are never unpacked and nothing is written to disk."""
from __future__ import annotations

import hashlib
import re
import unicodedata

from .finding import CLEAR, FOUND, Finding
from .urltools import INVISIBLE

SIGNATURES = [          # first bytes of a file -> what it really is
    (b"MZ", "program"), (b"\x7fELF", "program"), (b"\xcf\xfa\xed\xfe", "program"), (b"\xca\xfe\xba\xbe", "program"),
    (b"%PDF", "pdf"), (b"\x89PNG", "image"), (b"\xff\xd8\xff", "image"), (b"GIF8", "image"), (b"BM", "image"),
    (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"), (b"Rar!", "archive"), (b"7z\xbc\xaf", "archive"),
    (b"\x1f\x8b", "archive"), (b"\xd0\xcf\x11\xe0", "old_office"), (b"{\\rtf", "document"), (b"L\x00\x00\x00", "shortcut"),
    (b"#!", "script"), (b"ITSF", "program"),
]
DANGEROUS = set("exe scr com bat cmd pif msi msp jar js jse vbs vbe wsf wsh ps1 hta cpl lnk reg apk dmg pkg app iso "
                "img vhd chm scf url gadget appx msix sh".split())
MACRO = set("docm dotm xlsm xltm xlam pptm potm ppam xlsb".split())
WEB = {"html", "htm", "shtml", "xhtml", "mht", "mhtml", "svg"}
ARCHIVES = set("zip rar 7z gz tar bz2 xz cab ace arj z".split())
COMMON = set("pdf doc docx xls xlsx ppt pptx txt jpg jpeg png gif csv rtf mp3 mp4".split())
EXPECTED = {"pdf": {"pdf"}, "docx": {"zip"}, "xlsx": {"zip"}, "pptx": {"zip"}, "docm": {"zip"}, "xlsm": {"zip"},
            "zip": {"zip"}, "png": {"image"}, "jpg": {"image"}, "jpeg": {"image"}, "gif": {"image"},
            "doc": {"old_office", "document"}, "xls": {"old_office", "zip"}, "ppt": {"old_office"},
            "txt": {"text", "unknown"}, "csv": {"text", "unknown"}, "rar": {"archive"}, "7z": {"archive"}}


def real_type(data: bytes) -> str:
    for start, kind in SIGNATURES:
        if data.startswith(start):
            return kind
    head = data[:2048].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<svg", b"<?xml", b"<script")) or b"<script" in head:
        return "web_page"
    if not data:
        return "empty"
    if b"\x00" not in data[:2048]:
        try:
            data[:2048].decode("utf-8", "strict")
            return "text"
        except UnicodeDecodeError:
            pass
    return "unknown"


def clean_name(name: str) -> tuple[str, bool]:
    """The file name as plain text, and whether it used hidden characters."""
    base = re.split(r"[/\\]", name or "")[-1]
    hidden = bool(INVISIBLE.search(base))
    base = INVISIBLE.sub("", unicodedata.normalize("NFC", base)).strip() or "unnamed"
    return (base if len(base) <= 120 else base[:100] + "…" + base[-15:]), hidden


def check_attachment(filename: str, data: bytes) -> dict:
    """Facts for the report, plus findings."""
    name, hidden = clean_name(filename)
    parts = [p.strip().lower() for p in name.split(".")]
    extension = parts[-1] if len(parts) > 1 else ""
    kind, findings = real_type(data), []

    def add(code: str, weight: float, **params):
        findings.append(Finding("attachment", code, FOUND, weight, {"file": name, **params}))

    if hidden:
        add("file_hidden_characters", 0.7)
    if len(parts) > 2 and parts[-2] in COMMON | ARCHIVES and extension in DANGEROUS | MACRO | WEB | COMMON and parts[-2] != extension:
        add("file_double_extension", 0.85 if extension in DANGEROUS else 0.5, first="." + parts[-2], last="." + extension)
    if extension in DANGEROUS:
        add("file_dangerous", 0.8, ending="." + extension)
    elif kind in ("program", "shortcut", "script"):
        add("file_disguised_program", 0.95)
    elif extension in EXPECTED and kind not in EXPECTED[extension] and kind != "empty":
        add("file_wrong_type", 0.5, ending="." + extension, kind=kind)
    if extension in MACRO:
        add("file_macros", 0.55, ending="." + extension)
    if extension in WEB or (kind == "web_page" and extension not in WEB):
        add("file_web_page", 0.5)
    if extension in ARCHIVES:
        add("file_archive", 0.2)
    if not findings:
        findings.append(Finding("attachment", "file_clear", CLEAR, params={"file": name}))
    return {"name": name, "type": kind, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(), "findings": findings}
