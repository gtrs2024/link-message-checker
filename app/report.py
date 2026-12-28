"""Make the downloadable reports. Built in memory, sent, then discarded.

Everything here comes from a signed scan result, so a report can't be made for
a score the server never gave. Addresses are already defanged, and the PDF
contains no link objects.
"""
from __future__ import annotations

import csv
import datetime as dt
import io
import logging
from pathlib import Path

from fpdf import FPDF
from fpdf.enums import TableBordersLayout, TableCellFillMode
from fpdf.fonts import FontFace

from .i18n import Translator

logging.getLogger("fontTools").setLevel(logging.ERROR)       # it comments on every font it trims
IST = dt.timezone(dt.timedelta(hours=5, minutes=30))
FONTS = Path(__file__).parent / "static" / "fonts"
INK, GREY, GREEN, LINE = (26, 26, 24), (90, 90, 84), (24, 78, 56), (150, 150, 142)
COLOURS = {"high": (155, 28, 28), "suspicious": (138, 82, 0), "none": GREEN, "unknown": GREY, "error": GREY}
BREAKS = str.maketrans({c: c + "\u200b" for c in "/.-_?&=]"})     # lets long addresses wrap


class Report(FPDF):
    def __init__(self, t: Translator):
        super().__init__(format="A4")
        self.t = t
        self.set_margins(18, 16, 18)
        self.set_auto_page_break(True, 20)
        self.add_font("Plex", "", FONTS / "IBMPlexSansDevanagari-Regular.ttf")
        self.add_font("Plex", "B", FONTS / "IBMPlexSansDevanagari-SemiBold.ttf")
        self.add_font("Mono", "", FONTS / "IBMPlexMono-Regular.ttf")
        self.set_text_shaping(True)                 # joins Hindi letters correctly
        self.set_title(f"{t('site.name')}: {t('result.title')}")
        self.set_lang(t.lang)
        self.set_creator("phishing-risk-checker")
        self.add_page()

    def footer(self):
        self.set_y(-15)
        self.set_font("Plex", "", 8)
        self.set_text_color(*GREY)
        self.cell(0, 5, self.t("result.can_miss"))
        self.set_x(-30)
        self.cell(12, 5, f"{self.page_no()}/{{nb}}", align="R")

    def words(self, text: str, size: float = 10, bold: bool = False, colour=INK, mono: bool = False, gap: float = 1):
        self.set_font("Mono" if mono else "Plex", "B" if bold and not mono else "", size)
        self.set_text_color(*colour)
        self.multi_cell(0, size * 0.5, text.translate(BREAKS) if mono else text, align="L", new_x="LMARGIN", new_y="NEXT")
        self.ln(gap)

    def heading(self, text: str):
        if self.get_y() > 250:
            self.add_page()
        self.ln(3)
        self.words(text, 12, bold=True, gap=1)

    def grid(self, rows: list[list[str]], widths: tuple, header: bool = True, mono: tuple = ()):
        self.set_font("Plex", "", 9)
        self.set_text_color(*INK)
        self.set_draw_color(*LINE)
        self.set_line_width(0.2)
        with self.table(col_widths=widths, text_align="LEFT", line_height=4.8, padding=1.2, first_row_as_headings=header,
                        borders_layout=TableBordersLayout.ALL, cell_fill_mode=TableCellFillMode.NONE,
                        headings_style=FontFace(family="Plex", emphasis="BOLD", color=INK, fill_color=(238, 238, 230))) as table:
            for n, row in enumerate(rows):
                line = table.row()
                for i, cell in enumerate(row):
                    if i in mono and (n or not header):
                        line.cell(cell.translate(BREAKS), style=FontFace(family="Mono", size_pt=8))
                    else:
                        line.cell(cell)


def when(result: dict) -> str:
    """Indian time, because most users are in India."""
    return dt.datetime.fromisoformat(result["time"]).astimezone(IST).strftime("%Y-%m-%d %H:%M IST")


def subject_rows(r: dict, t: Translator) -> list[list[str]]:
    s, rows = r["subject"], []
    if s.get("url"):
        rows.append([t("result.subject_url"), s["url"]])
    if r["kind"] == "email":
        rows.append([t("result.subject_sender"), s.get("sender") or t("result.subject_none")])
        if s.get("worst_url"):
            rows.append([t("result.subject_worst"), s["worst_url"]])
        rest = [u for u in s.get("links", []) if u != s.get("worst_url")]
        if rest:
            rows.append([t("result.subject_links"), "\n".join(rest)])
    for f in s.get("files", []):
        rows.append([t("result.subject_files"), f"{f['name']}\n{t('result.file_type')}: {t('kind_of_file.' + f['type'])}\n"
                                                f"{t('result.file_hash')}: {f['sha256']}"])
    return rows


def _one(pdf: Report, r: dict, t: Translator, size: int = 30) -> None:
    colour = COLOURS[r["label"]]
    pdf.set_draw_color(*INK)
    pdf.set_line_width(0.5)
    pdf.line(18, pdf.get_y(), 192, pdf.get_y())
    pdf.ln(4)
    top = pdf.get_y()
    pdf.set_font("Plex", "B", size)
    pdf.set_text_color(*colour)
    pdf.cell(34, size * 0.42, str(r["score"]))
    pdf.set_xy(18, top + size * 0.45)
    pdf.set_font("Plex", "", 8)
    pdf.set_text_color(*GREY)
    pdf.cell(34, 4, t("result.of"))
    pdf.set_left_margin(54)
    pdf.set_xy(54, top)
    pdf.words(t("label." + r["label"]), 15, bold=True, colour=colour)
    pdf.words(t("advice." + r["advice"]), 10)
    if r["partial"]:
        pdf.words(t("result.partial"), 9, colour=COLOURS["suspicious"])
    pdf.set_left_margin(18)
    pdf.set_y(max(pdf.get_y(), top + size * 0.45 + 6))
    pdf.heading(t("result.checked"))
    pdf.grid(subject_rows(r, t) + [[t("result.time"), when(r)], [t("result.model"), r["model"]]], (42, 132), header=False, mono=(1,)
             if t.lang == "en" else ())
    pdf.heading(t("result.table"))
    done = [x for x in r["rows"] if x["status"] in ("found", "clear")]
    pdf.grid([[t("result.col_check"), t("result.col_found"), t("result.col_effect")]]
             + [[t("check." + x["check"]), t.finding(x), t("effect." + x["effect"])] for x in done], (38, 108, 28))
    pdf.heading(t("result.missing"))
    missing = [x for x in r["rows"] if x["status"] in ("failed", "skipped")]
    if missing:
        pdf.grid([[t("check." + x["check"]), t.finding(x)] for x in missing], (38, 136), header=False)
    else:
        pdf.words(t("result.missing_none"), 9.5)
    pdf.heading(t("result.services"))
    pdf.words(", ".join(t("service." + s) for s in r["services"]) or t("result.services_none"), 9.5)
    if r["label"] == "high":
        pdf.heading(t("clicked.title"))
        for n, step in enumerate(t.get("clicked.steps"), 1):
            pdf.words(f"{n}. {step.replace('cybercrime.gov.in', 'cybercrime[.]gov[.]in')}", 9.5, gap=0.6)


def make_pdf(results: list[dict], lang: str) -> bytes:
    t = Translator(lang)
    pdf = Report(t)
    pdf.words(t("site.name"), 9, colour=GREY, gap=0)
    pdf.words(t("site.tagline"), 18, bold=True, gap=2)
    good = [r for r in results if "error" not in r]
    if len(results) > 1:
        pdf.words(t("result.bulk_title", n=len(results)), 12, bold=True)
        pdf.words(bulk_summary(results, t), 9.5)
        pdf.grid([[t("result.subject_url"), t("result.score"), t("history.result")]] + [
            [r["subject"].get("url") or "-", str(r.get("score", "-")), t("label." + r.get("label", "error"))] for r in results],
            (112, 22, 40), mono=(0,))
        for r in good:
            pdf.add_page()
            _one(pdf, r, t, 22)
    elif good:
        _one(pdf, good[0], t)
    return bytes(pdf.output())


def bulk_summary(results: list[dict], t: Translator) -> str:
    count = {k: 0 for k in ("high", "suspicious", "none", "unknown", "error")}
    for r in results:
        count[r.get("label", "error")] += 1
    return t("result.bulk_summary", errors=count.pop("error"), **count)


def safe_cell(text: str) -> str:
    """Stop a spreadsheet from running a cell as a formula."""
    text = str(text).replace("\r", " ").replace("\n", " ")
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t") else text


def make_csv(results: list[dict], lang: str) -> bytes:
    t, out = Translator(lang), io.StringIO()
    w = csv.writer(out, quoting=csv.QUOTE_ALL)
    w.writerow([t("result.subject_url"), t("history.domain"), t("result.score"), t("history.result"), t("result.bulk_detail"), t("result.time")])
    for r in results:
        if "error" in r:
            w.writerow(["", "", "", t("label.error"), t("error." + r["error"]), ""])
            continue
        why = " ".join(t.finding(x) for x in r["rows"] if x["status"] == "found")
        w.writerow([safe_cell(x) for x in (r["subject"]["url"], r["subject"]["domain"], r["score"], t("label." + r["label"]), why, when(r))])
    return ("\ufeff" + out.getvalue()).encode("utf-8")
