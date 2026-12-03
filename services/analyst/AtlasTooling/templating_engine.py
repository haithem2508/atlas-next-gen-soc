"""
Atlas SOC Report Generator — Professional PDF with KPIs, severity charts, and SOC metrics.
"""

import json
import logging
import re
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm, inch
from reportlab.platypus import (
    BaseDocTemplate, Frame, PageTemplate,
    SimpleDocTemplate, Table, TableStyle, Paragraph,
    Spacer, PageBreak, KeepTogether, HRFlowable,
)
from reportlab.platypus.flowables import Flowable
from reportlab.lib.utils import simpleSplit

from langchain_core.tools import tool

logger = logging.getLogger("Atlas.ReportEngine")

# ── Colour palette ─────────────────────────────────────────────────────────────
C = {
    "cover_bg":   colors.white,
    "cover_fg":   colors.HexColor("#1a202c"),
    "brand":      colors.HexColor("#00a896"),
    "brand_dim":  colors.HexColor("#007a6e"),
    "text":       colors.HexColor("#1a202c"),
    "text_mid":   colors.HexColor("#4a5568"),
    "text_muted": colors.HexColor("#718096"),
    "rule":       colors.HexColor("#d1d5db"),
    "row_alt":    colors.HexColor("#f3f4f6"),
    "th_bg":      colors.HexColor("#1e293b"),
    "th_fg":      colors.HexColor("#ffffff"),
    "CRITICAL":   colors.HexColor("#e53e3e"),
    "HIGH":       colors.HexColor("#dd6b20"),
    "MEDIUM":     colors.HexColor("#d69e2e"),
    "LOW":        colors.HexColor("#38a169"),
    "INFO":       colors.HexColor("#3182ce"),
    "UNKNOWN":    colors.HexColor("#718096"),
}

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

PW, PH = A4                     # 595 × 842 pt
MARGIN  = 18 * mm
CW      = PW - 2 * MARGIN       # content width


# ── Styles ─────────────────────────────────────────────────────────────────────
def _styles():
    base = getSampleStyleSheet()
    def add(name, **kw):
        base.add(ParagraphStyle(name=name, **kw))

    add("CoverTitle",    fontSize=34, textColor=C["brand"],    fontName="Helvetica-Bold",
        alignment=TA_CENTER, spaceAfter=6, leading=42)
    add("CoverSub",      fontSize=13, textColor=C["text_mid"], fontName="Helvetica",
        alignment=TA_CENTER, spaceAfter=4, leading=18)
    add("CoverMeta",     fontSize=9,  textColor=C["text_muted"],
        fontName="Helvetica", alignment=TA_CENTER, spaceAfter=5, leading=16)

    add("SecHead",       fontSize=11, textColor=colors.white,  fontName="Helvetica-Bold",
        alignment=TA_LEFT, spaceAfter=0, spaceBefore=0, leading=16)
    add("SubHead",       fontSize=10, textColor=C["text"],     fontName="Helvetica-Bold",
        spaceAfter=6, spaceBefore=10, leading=16)
    add("Body",          fontSize=9,  textColor=colors.black, fontName="Helvetica",
        spaceAfter=6, leading=16, alignment=TA_JUSTIFY)
    add("BodyBold",      fontSize=9,  textColor=colors.black, fontName="Helvetica-Bold",
        spaceAfter=4, leading=16)
    add("BodyLabel",     fontSize=8,  textColor=C["text_mid"], fontName="Helvetica-Bold",
        spaceAfter=2, leading=14)
    add("Muted",         fontSize=8,  textColor=C["text_mid"], fontName="Helvetica",
        spaceAfter=4, leading=14)
    add("TableHead",     fontSize=8,  textColor=C["th_fg"],    fontName="Helvetica-Bold",
        alignment=TA_LEFT, leading=12)
    add("TableCell",     fontSize=8,  textColor=C["text"],     fontName="Helvetica",
        leading=14, spaceAfter=2)
    add("TableCellMono", fontSize=7.5, textColor=C["text_mid"], fontName="Courier",
        leading=13, spaceAfter=2)
    add("SocBullet",     fontSize=9,  textColor=C["text"],     fontName="Helvetica",
        leftIndent=14, firstLineIndent=-10, spaceAfter=5, leading=16)
    add("SevCritical",   fontSize=8,  textColor=C["CRITICAL"], fontName="Helvetica-Bold", leading=12)
    add("SevHigh",       fontSize=8,  textColor=C["HIGH"],     fontName="Helvetica-Bold", leading=12)
    add("SevMedium",     fontSize=8,  textColor=C["MEDIUM"],   fontName="Helvetica-Bold", leading=12)
    add("SevLow",        fontSize=8,  textColor=C["LOW"],      fontName="Helvetica-Bold", leading=12)
    return base

STYLES = _styles()

# Shared spacing constants (all in points)
SP_XS  = 4 * mm   # ~11 pt — tight gap between sibling elements
SP_SM  = 6 * mm   # ~17 pt — gap after section header
SP_MD  = 10 * mm  # ~28 pt — gap between sections
SP_LG  = 16 * mm  # ~45 pt — gap before major section bar


# ── Custom flowables ───────────────────────────────────────────────────────────

class _ColourBar(Flowable):
    """A full-width colour band used as section headers."""
    def __init__(self, text, bg=None, fg=None, height=28):
        super().__init__()
        self.text   = text
        self.bg     = bg or C["th_bg"]
        self.fg     = fg or C["th_fg"]
        self.height = height
        self.width  = CW

    def wrap(self, aw, ah):
        self.width = aw
        return aw, self.height

    def draw(self):
        c = self.canv
        c.saveState()
        # Left accent stripe
        c.setFillColor(C["brand"])
        c.rect(0, 0, 4, self.height, fill=1, stroke=0)
        # Background
        c.setFillColor(self.bg)
        c.rect(4, 0, self.width - 4, self.height, fill=1, stroke=0)
        # Text — always white, regardless of any prior canvas state
        c.setFillColor(colors.white)
        c.setStrokeColor(colors.white)
        c.setFont("Helvetica-Bold", 10)
        c.drawString(14, (self.height - 10) / 2, self.text)
        c.restoreState()


class _SeverityBar(Flowable):
    """Horizontal stacked severity bar chart."""
    def __init__(self, counts: dict, width=None):
        super().__init__()
        self.counts = counts
        self._w     = width or CW
        self.height = 52

    def wrap(self, aw, ah):
        self._w = aw
        return aw, self.height

    def draw(self):
        c    = self.canv
        c.saveState()
        data = {k: self.counts.get(k, 0) for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
        total = sum(data.values()) or 1
        bar_h = 20
        bar_y = self.height - bar_h - 2
        x = 0
        for sev, count in data.items():
            w = (count / total) * self._w
            if w < 1:
                continue
            c.setFillColor(C[sev])
            c.rect(x, bar_y, w, bar_h, fill=1, stroke=0)
            # White count label inside bar segment
            if w > 24:
                c.setFillColor(colors.white)
                c.setFont("Helvetica-Bold", 9)
                c.drawCentredString(x + w / 2, bar_y + 6, str(count))
            x += w

        # Legend row below bar
        legend_x = 0
        legend_y = bar_y - 22
        for sev, count in data.items():
            pct = int(count / total * 100)
            # Coloured swatch
            c.setFillColor(C[sev])
            c.rect(legend_x, legend_y + 2, 11, 11, fill=1, stroke=0)
            # Dark label text
            c.setFillColor(colors.HexColor("#2d3748"))
            c.setFont("Helvetica-Bold", 8)
            c.drawString(legend_x + 14, legend_y + 3, f"{sev}  {count}  ({pct}%)")
            legend_x += 120
        c.restoreState()


# ── Page templates (header/footer) ────────────────────────────────────────────

def _cover_page(canvas, doc):
    canvas.saveState()
    # White background
    canvas.setFillColor(colors.white)
    canvas.rect(0, 0, PW, PH, fill=1, stroke=0)
    # Teal top accent bar
    canvas.setFillColor(C["brand"])
    canvas.rect(0, PH - 8 * mm, PW, 8 * mm, fill=1, stroke=0)
    # Teal bottom accent bar
    canvas.rect(0, 0, PW, 6 * mm, fill=1, stroke=0)
    canvas.restoreState()


def _body_page(canvas, doc):
    canvas.saveState()
    # Explicit white background — prevents dark cover template bleed-through
    canvas.setFillColor(colors.white)
    canvas.rect(0, 0, PW, PH, fill=1, stroke=0)
    # Top rule
    canvas.setStrokeColor(C["brand"])
    canvas.setLineWidth(2)
    canvas.line(MARGIN, PH - 12*mm, PW - MARGIN, PH - 12*mm)
    # Header text
    canvas.setFont("Helvetica-Bold", 7)
    canvas.setFillColor(C["brand"])
    canvas.drawString(MARGIN, PH - 9*mm, "ATLAS SOC INTELLIGENCE PLATFORM")
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(C["text_muted"])
    canvas.drawRightString(PW - MARGIN, PH - 9*mm, "CONFIDENTIAL — RESTRICTED DISTRIBUTION")
    # Bottom rule
    canvas.setStrokeColor(C["rule"])
    canvas.setLineWidth(0.5)
    canvas.line(MARGIN, 14*mm, PW - MARGIN, 14*mm)
    # Footer
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(C["text_muted"])
    canvas.drawString(MARGIN, 10*mm, f"Atlas Automated SOC Report")
    canvas.drawRightString(PW - MARGIN, 10*mm, f"Page {doc.page}")
    canvas.restoreState()


# ── Helper builders ────────────────────────────────────────────────────────────

def _sev_colour(sev: str):
    return C.get(sev.upper(), C["UNKNOWN"])


def _sev_style(sev: str) -> ParagraphStyle:
    m = {"CRITICAL": "SevCritical", "HIGH": "SevHigh", "MEDIUM": "SevMedium", "LOW": "SevLow"}
    return STYLES[m.get(sev.upper(), "Muted")]


def _kpi_cell(label: str, value: str, sub: str, accent_color=None) -> list:
    """Return [header_para, value_para, sub_para] for one KPI cell."""
    ac = accent_color or C["brand"]
    return [
        Paragraph(f"<b>{label}</b>",
                  ParagraphStyle("_kh", fontSize=7, textColor=C["th_fg"],
                                 fontName="Helvetica-Bold", alignment=TA_CENTER, leading=10)),
        Paragraph(f"<b>{value}</b>",
                  ParagraphStyle("_kv", fontSize=16, textColor=ac, fontName="Helvetica-Bold",
                                 alignment=TA_CENTER, leading=20)),
        Paragraph(sub,
                  ParagraphStyle("_ks", fontSize=7, textColor=C["text_muted"],
                                 fontName="Helvetica", alignment=TA_CENTER, leading=11)),
    ]


def _kpi_table(rows_of_metrics: list) -> Table:
    """Build a KPI grid.
    rows_of_metrics: list of rows, each row is a list of (label, value, sub[, accent_color]).
    All rows must have the same number of columns.
    """
    cols = len(rows_of_metrics[0])
    col_w = CW / cols

    table_data = []
    style = [
        ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("GRID",          (0, 0), (-1, -1), 0.5, C["rule"]),
        ("TOPPADDING",    (0, 0), (-1, -1), 0),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
        ("LEFTPADDING",   (0, 0), (-1, -1), 3),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 3),
    ]

    out_row = 0
    for row_metrics in rows_of_metrics:
        # Each metric becomes 3 sub-rows: header / value / sub-label
        header_row, value_row, sub_row = [], [], []
        for m in row_metrics:
            ac = m[3] if len(m) > 3 else None
            cell = _kpi_cell(m[0], m[1], m[2], ac)
            header_row.append(cell[0])
            value_row.append(cell[1])
            sub_row.append(cell[2])

        # Header row: dark background, white text
        style.append(("BACKGROUND",    (0, out_row),     (-1, out_row),     C["th_bg"]))
        style.append(("TOPPADDING",    (0, out_row),     (-1, out_row),     7))
        style.append(("BOTTOMPADDING", (0, out_row),     (-1, out_row),     7))
        # Value row: white background
        style.append(("BACKGROUND",    (0, out_row + 1), (-1, out_row + 1), colors.white))
        style.append(("TOPPADDING",    (0, out_row + 1), (-1, out_row + 1), 10))
        style.append(("BOTTOMPADDING", (0, out_row + 1), (-1, out_row + 1), 10))
        # Sub-label row: light background
        style.append(("BACKGROUND",    (0, out_row + 2), (-1, out_row + 2), C["row_alt"]))
        style.append(("TOPPADDING",    (0, out_row + 2), (-1, out_row + 2), 5))
        style.append(("BOTTOMPADDING", (0, out_row + 2), (-1, out_row + 2), 5))

        # Heavier bottom border between metric groups
        if out_row > 0:
            style.append(("LINEABOVE", (0, out_row), (-1, out_row), 1.5, C["brand"]))

        table_data.extend([header_row, value_row, sub_row])
        out_row += 3

    t = Table(table_data, colWidths=[col_w] * cols)
    t.setStyle(TableStyle(style))
    return t


def _finding_block(finding: dict, idx: int) -> list:
    """Return a list of flowables for one finding — allows page breaks within long findings."""
    sev   = finding.get("severity", "MEDIUM").upper()
    title = finding.get("title", "Unnamed Finding")
    desc  = finding.get("description", "")
    inds  = finding.get("indicators", [])
    rec   = finding.get("recommendation", "")
    mitre = finding.get("mitre", "")

    sev_col = _sev_colour(sev)
    elements = []

    # ── Header banner ──────────────────────────────────────────────────────────
    banner_data = [[
        Paragraph(f"<b>[F{idx}]  {title}</b>",
                  ParagraphStyle("_fh", fontSize=10, textColor=colors.white,
                                 fontName="Helvetica-Bold", leading=15)),
        Paragraph(f"<b>  {sev}  </b>",
                  ParagraphStyle("_fb", fontSize=9, textColor=colors.white,
                                 fontName="Helvetica-Bold", alignment=TA_CENTER, leading=13)),
    ]]
    banner = Table(banner_data, colWidths=[CW * 0.80, CW * 0.20])
    banner.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), sev_col),
        ("TEXTCOLOR",     (0, 0), (-1, -1), colors.white),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",    (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
        ("LEFTPADDING",   (0, 0), (0,  -1), 10),
        ("RIGHTPADDING",  (-1, 0), (-1, -1), 8),
    ]))
    elements.append(banner)

    # ── Body rows ──────────────────────────────────────────────────────────────
    def _label(text):
        return Paragraph(text, ParagraphStyle(
            "_lbl", fontSize=8, textColor=colors.HexColor("#374151"),
            fontName="Helvetica-Bold", leading=14
        ))

    body_rows = []
    if desc:
        body_rows.append([_label("Description"), Paragraph(desc, STYLES["Body"])])
    if mitre:
        body_rows.append([_label("MITRE ATT&amp;CK"), Paragraph(f"<b>{mitre}</b>", STYLES["TableCellMono"])])
    if inds:
        ind_text = "<br/>".join(f"• {i}" for i in (inds if isinstance(inds, list) else [inds]))
        body_rows.append([_label("Indicators"), Paragraph(ind_text, STYLES["TableCellMono"])])
    if rec:
        body_rows.append([_label("Recommendation"), Paragraph(rec, STYLES["Body"])])

    if body_rows:
        # Alternate row backgrounds for readability
        body_style = [
            ("GRID",          (0, 0), (-1, -1), 0.5, C["rule"]),
            ("VALIGN",        (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING",    (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ("LEFTPADDING",   (0, 0), (-1, -1), 10),
            ("RIGHTPADDING",  (0, 0), (-1, -1), 10),
            # Left accent column
            ("BACKGROUND",    (0, 0), (0, -1),  C["row_alt"]),
            # Severity left border on label column
            ("LINEABOVE",     (0, 0), (0, 0),   2, sev_col),
        ]
        for i, _ in enumerate(body_rows):
            bg = colors.white if i % 2 == 0 else C["row_alt"]
            body_style.append(("BACKGROUND", (1, i), (1, i), bg))

        body_t = Table(body_rows, colWidths=[CW * 0.18, CW * 0.82])
        body_t.setStyle(TableStyle(body_style))
        elements.append(body_t)

    elements.append(Spacer(1, SP_SM))
    return elements


def _ioc_table(iocs: list) -> Table:
    header = [
        Paragraph("TYPE",   STYLES["TableHead"]),
        Paragraph("VALUE",  STYLES["TableHead"]),
        Paragraph("SOURCE", STYLES["TableHead"]),
    ]
    rows = [header]
    for ioc in iocs:
        rows.append([
            Paragraph(ioc.get("type", "—").upper(), STYLES["BodyBold"]),
            Paragraph(ioc.get("value", "")[:120], STYLES["TableCellMono"]),
            Paragraph(ioc.get("source", "")[:60], STYLES["Muted"]),
        ])

    t = Table(rows, colWidths=[CW * 0.13, CW * 0.55, CW * 0.32])
    style = [
        ("BACKGROUND",    (0, 0), (-1, 0),  C["th_bg"]),
        ("TEXTCOLOR",     (0, 0), (-1, 0),  C["th_fg"]),
        ("GRID",          (0, 0), (-1, -1), 0.5, C["rule"]),
        ("TOPPADDING",    (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING",   (0, 0), (-1, -1), 8),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 8),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
    ]
    for i in range(1, len(rows)):
        bg = colors.white if i % 2 else C["row_alt"]
        style.append(("BACKGROUND", (0, i), (-1, i), bg))
    t.setStyle(TableStyle(style))
    return t


def _timeline_table(events: list) -> Table:
    header = [
        Paragraph("TIMESTAMP", STYLES["TableHead"]),
        Paragraph("EVENT",     STYLES["TableHead"]),
        Paragraph("SOURCE",    STYLES["TableHead"]),
    ]
    rows = [header]
    for ev in sorted(events, key=lambda e: e.get("timestamp", "")):
        rows.append([
            Paragraph(ev.get("timestamp", ""), STYLES["TableCellMono"]),
            Paragraph(ev.get("event", ""),     STYLES["TableCell"]),
            Paragraph(ev.get("source", ""),    STYLES["Muted"]),
        ])
    t = Table(rows, colWidths=[CW * 0.24, CW * 0.52, CW * 0.24])
    style = [
        ("BACKGROUND",    (0, 0), (-1, 0),  C["th_bg"]),
        ("TEXTCOLOR",     (0, 0), (-1, 0),  C["th_fg"]),
        ("GRID",          (0, 0), (-1, -1), 0.5, C["rule"]),
        ("TOPPADDING",    (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING",   (0, 0), (-1, -1), 8),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 8),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
    ]
    for i in range(1, len(rows)):
        bg = colors.white if i % 2 else C["row_alt"]
        style.append(("BACKGROUND", (0, i), (-1, i), bg))
    t.setStyle(TableStyle(style))
    return t


def _mitre_table(techniques: list) -> Table:
    header = [
        Paragraph("TECHNIQUE",   STYLES["TableHead"]),
        Paragraph("NAME",        STYLES["TableHead"]),
        Paragraph("TACTIC",      STYLES["TableHead"]),
        Paragraph("FINDING REF", STYLES["TableHead"]),
    ]
    rows = [header]
    for tech in techniques:
        rows.append([
            Paragraph(tech.get("id", "—"),      STYLES["TableCellMono"]),
            Paragraph(tech.get("name", "—"),    STYLES["TableCell"]),
            Paragraph(tech.get("tactic", "—"),  STYLES["Muted"]),
            Paragraph(tech.get("finding", "—"), STYLES["Muted"]),
        ])
    tbl = Table(rows, colWidths=[CW * 0.16, CW * 0.32, CW * 0.26, CW * 0.26])
    style = [
        ("BACKGROUND",    (0, 0), (-1, 0),  C["th_bg"]),
        ("TEXTCOLOR",     (0, 0), (-1, 0),  C["th_fg"]),
        ("GRID",          (0, 0), (-1, -1), 0.5, C["rule"]),
        ("TOPPADDING",    (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("LEFTPADDING",   (0, 0), (-1, -1), 8),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 8),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
    ]
    for i in range(1, len(rows)):
        bg = colors.white if i % 2 else C["row_alt"]
        style.append(("BACKGROUND", (0, i), (-1, i), bg))
    tbl.setStyle(TableStyle(style))
    return tbl


# ── Main builder ───────────────────────────────────────────────────────────────

def _safe_json(raw, default):
    if not raw:
        return default
    if isinstance(raw, (list, dict)):
        return raw
    try:
        return json.loads(raw)
    except Exception:
        return default


def build_pdf(
    title: str,
    summary: str,
    findings: list,
    iocs: list,
    affected_assets: list,
    recommendations: list,
    timeline: list,
    mitre: list,
    analyst: str = "Atlas AI",
    investigation_type: str = "Automated Threat Analysis",
    mttd: str = "N/A",
    mttr: str = "N/A",
    risk_score: str = "N/A",
) -> str:
    output_dir = Path("/tmp/atlas_reports")
    output_dir.mkdir(parents=True, exist_ok=True)
    safe_title = re.sub(r"[^a-zA-Z0-9_\-]", "_", title)[:40]
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = output_dir / f"atlas_{safe_title}_{ts}.pdf"

    # ── Document with two page templates ──────────────────────────────────────
    doc = BaseDocTemplate(
        str(filepath),
        pagesize=A4,
        rightMargin=MARGIN,
        leftMargin=MARGIN,
        topMargin=18 * mm,
        bottomMargin=20 * mm,
        title=title,
        author="Atlas SOC Intelligence Platform",
    )

    cover_frame = Frame(0, 0, PW, PH, id="cover")
    body_frame  = Frame(
        MARGIN, 20 * mm,
        CW, PH - 20 * mm - 16 * mm,
        id="body"
    )

    doc.addPageTemplates([
        PageTemplate(id="cover", frames=[cover_frame], onPage=_cover_page),
        PageTemplate(id="body",  frames=[body_frame],  onPage=_body_page),
    ])

    story = []
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
    report_id = f"ATL-{datetime.now().strftime('%Y%m%d-%H%M')}"

    # ── COUNT SEVERITIES ──────────────────────────────────────────────────────
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        s = f.get("severity", "LOW").upper()
        if s in sev_counts:
            sev_counts[s] += 1

    overall_sev = "LOW"
    for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if sev_counts[s] > 0:
            overall_sev = s
            break

    # ─────────────────────────────────────────────────────────────────────────
    # COVER PAGE
    # ─────────────────────────────────────────────────────────────────────────
    story.append(Spacer(1, 55 * mm))
    story.append(Paragraph("ATLAS", STYLES["CoverTitle"]))
    story.append(Paragraph("SOC Intelligence Platform", STYLES["CoverSub"]))
    story.append(Spacer(1, 8 * mm))

    # Severity badge  — no unicode: Helvetica has no extended glyphs
    badge_color = _sev_colour(overall_sev)
    badge_data = [[Paragraph(
        f'<b>OVERALL SEVERITY: {overall_sev}</b>',
        ParagraphStyle("_badge", fontSize=12, fontName="Helvetica-Bold",
                       alignment=TA_CENTER, textColor=colors.white, leading=16)
    )]]
    badge_t = Table(badge_data, colWidths=[90 * mm])
    badge_t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), badge_color),
        ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
        ("TOPPADDING",    (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ("LEFTPADDING",   (0, 0), (-1, -1), 16),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 16),
    ]))
    badge_wrap = Table([[badge_t]], colWidths=[PW])
    badge_wrap.setStyle(TableStyle([
        ("ALIGN",      (0, 0), (-1, -1), "CENTER"),
        ("BACKGROUND", (0, 0), (-1, -1), colors.white),
    ]))
    story.append(badge_wrap)
    story.append(Spacer(1, 10 * mm))

    # Report title
    story.append(Paragraph(title, ParagraphStyle(
        "_ct2", fontSize=20, textColor=C["text"], fontName="Helvetica-Bold",
        alignment=TA_CENTER, spaceAfter=4
    )))
    story.append(Spacer(1, 8 * mm))

    # Metadata table
    meta_items = [
        ("Classification", "CONFIDENTIAL — RESTRICTED"),
        ("Report ID",      report_id),
        ("Investigation",  investigation_type),
        ("Analyst",        analyst),
        ("Generated",      now_str),
    ]
    meta_data  = [[
        Paragraph(f'<font color="#718096">{k}</font>', STYLES["CoverMeta"]),
        Paragraph(f'<b>{v}</b>', STYLES["CoverMeta"]),
    ] for k, v in meta_items]
    meta_t = Table(meta_data, colWidths=[40 * mm, 80 * mm])
    meta_t.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), colors.white),
        ("ALIGN",         (0, 0), (-1, -1), "LEFT"),
        ("ALIGN",         (0, 0), (0, -1),  "RIGHT"),
        ("TOPPADDING",    (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    meta_wrap = Table([[meta_t]], colWidths=[PW])
    meta_wrap.setStyle(TableStyle([
        ("ALIGN",      (0, 0), (-1, -1), "CENTER"),
        ("BACKGROUND", (0, 0), (-1, -1), colors.white),
    ]))
    story.append(meta_wrap)

    # Switch to body template
    story.append(PageBreak())
    from reportlab.platypus import NextPageTemplate
    story.insert(0, NextPageTemplate("cover"))
    story.append(NextPageTemplate("body"))

    def _section(num, title):
        """Section header with consistent top breathing room."""
        return [Spacer(1, SP_MD), _ColourBar(f"{num}.  {title}"), Spacer(1, SP_SM)]

    # ─────────────────────────────────────────────────────────────────────────
    # PAGE 2 — EXECUTIVE SUMMARY
    # ─────────────────────────────────────────────────────────────────────────
    story.extend(_section(1, "EXECUTIVE SUMMARY"))
    if summary:
        for para in summary.split("\n"):
            para = para.strip()
            if para:
                story.append(Paragraph(para, STYLES["Body"]))
                story.append(Spacer(1, SP_XS))

    # ── Compute derived SOC KPIs ──────────────────────────────────────────────
    total_f      = len(findings)
    crit_count   = sev_counts["CRITICAL"]
    high_count   = sev_counts["HIGH"]
    med_count    = sev_counts["MEDIUM"]
    low_count    = sev_counts["LOW"]
    asset_count  = len(affected_assets)
    ioc_count    = len(iocs)

    # Critical rate — % of findings that are CRITICAL or HIGH
    crit_rate    = round((crit_count + high_count) / max(total_f, 1) * 100)

    # Threat density — findings per affected asset
    density      = f"{total_f / max(asset_count, 1):.1f}x"

    # Open (unresolved) findings — all findings are open until MTTR is known
    open_str     = str(total_f) if mttr in ("N/A", "Pending", "") else f"{crit_count + high_count}"

    # Timeline coverage — compact date range
    def _short_date(iso: str) -> str:
        """Convert 'YYYY-MM-DD HH:MM' or 'YYYY-MM-DD' to 'MMM DD' (e.g. 'Apr 13')."""
        months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"]
        try:
            parts = iso.strip()[:10].split("-")
            return f"{months[int(parts[1])-1]} {int(parts[2])}"
        except Exception:
            return iso[:10]

    if timeline and len(timeline) >= 2:
        try:
            times = sorted(e.get("timestamp", "") for e in timeline if e.get("timestamp"))
            start, end = _short_date(times[0]), _short_date(times[-1])
            tl_span = start if start == end else f"{start}-{end}"
        except Exception:
            tl_span = f"{len(timeline)} events"
    elif timeline:
        tl_span = f"{len(timeline)} event"
    else:
        tl_span = "N/A"

    # ─────────────────────────────────────────────────────────────────────────
    # SOC KPI METRICS — 2-row grid
    # ─────────────────────────────────────────────────────────────────────────
    story.extend(_section(2, "SOC METRICS & KEY PERFORMANCE INDICATORS"))
    story.append(_kpi_table([
        # Row 1 — risk & findings
        [
            ("RISK SCORE",      risk_score,                    "overall risk rating",       C["CRITICAL"] if crit_count else C["HIGH"]),
            ("CRITICAL",        str(crit_count),               "findings requiring action",  C["CRITICAL"]),
            ("HIGH",            str(high_count),               "high-severity findings",     C["HIGH"]),
            ("MEDIUM / LOW",    f"{med_count} / {low_count}",  "lower severity findings",    C["MEDIUM"]),
        ],
        # Row 2 — operations & coverage
        [
            ("MTTD",            mttd,                          "mean time to detect",        C["brand"]),
            ("MTTR",            mttr,                          "mean time to respond",       C["brand"]),
            ("ASSETS AT RISK",  str(asset_count),              "devices / users impacted",   C["brand"]),
            ("IOCs DETECTED",   str(ioc_count),                "indicators of compromise",   C["brand"]),
        ],
    ]))
    story.append(Spacer(1, SP_SM))

    # Secondary KPI strip — threat density, critical rate, open findings, timeline span
    story.append(_kpi_table([
        [
            ("THREAT DENSITY",  density,           "findings per asset",          C["text_mid"]),
            ("CRITICAL RATE",   f"{crit_rate}%",   "critical+high / total",       C["HIGH"] if crit_rate >= 50 else C["MEDIUM"]),
            ("OPEN FINDINGS",   open_str,           "awaiting remediation",        C["CRITICAL"] if (int(open_str) if open_str.isdigit() else 1) >= 1 else C["LOW"]),
            ("TIMELINE SPAN",   tl_span,    "observation window",          C["brand"]),
        ],
    ]))
    story.append(Spacer(1, SP_SM))
    story.append(Paragraph("Severity Distribution", STYLES["SubHead"]))
    story.append(_SeverityBar(sev_counts, width=CW))

    # ─────────────────────────────────────────────────────────────────────────
    # AFFECTED ASSETS
    # ─────────────────────────────────────────────────────────────────────────
    if affected_assets:
        story.extend(_section(3, "AFFECTED ASSETS"))
        asset_data = [[
            Paragraph("#",     STYLES["TableHead"]),
            Paragraph("ASSET", STYLES["TableHead"]),
            Paragraph("TYPE",  STYLES["TableHead"]),
        ]]
        for idx_a, a in enumerate(affected_assets, 1):
            parts = a.split("|") if "|" in a else [a, ""]
            asset_data.append([
                Paragraph(str(idx_a), STYLES["Muted"]),
                Paragraph(parts[0].strip(), STYLES["Body"]),
                Paragraph(parts[1].strip() if len(parts) > 1 else "—", STYLES["Muted"]),
            ])
        asset_t = Table(asset_data, colWidths=[CW * 0.06, CW * 0.67, CW * 0.27])
        asset_t.setStyle(TableStyle([
            ("BACKGROUND",    (0, 0), (-1, 0),  C["th_bg"]),
            ("TEXTCOLOR",     (0, 0), (-1, 0),  C["th_fg"]),
            ("GRID",          (0, 0), (-1, -1), 0.5, C["rule"]),
            ("TOPPADDING",    (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LEFTPADDING",   (0, 0), (-1, -1), 8),
            ("RIGHTPADDING",  (0, 0), (-1, -1), 8),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [colors.white, C["row_alt"]]),
        ]))
        story.append(asset_t)

    # ─────────────────────────────────────────────────────────────────────────
    # FINDINGS
    # ─────────────────────────────────────────────────────────────────────────
    if findings:
        story.append(PageBreak())
        story.extend(_section(4, "THREAT FINDINGS"))
        sorted_findings = sorted(findings,
            key=lambda f: SEV_ORDER.get(f.get("severity", "LOW").upper(), 9))
        for i, f in enumerate(sorted_findings, 1):
            story.extend(_finding_block(f, i))

    # ─────────────────────────────────────────────────────────────────────────
    # IOCs
    # ─────────────────────────────────────────────────────────────────────────
    if iocs:
        story.append(PageBreak())
        story.extend(_section(5, "INDICATORS OF COMPROMISE (IOCs)"))
        story.append(_ioc_table(iocs))

    # ─────────────────────────────────────────────────────────────────────────
    # TIMELINE
    # ─────────────────────────────────────────────────────────────────────────
    if timeline:
        story.extend(_section(6, "EVENT TIMELINE"))
        story.append(_timeline_table(timeline))

    # ─────────────────────────────────────────────────────────────────────────
    # MITRE ATT&CK
    # ─────────────────────────────────────────────────────────────────────────
    if mitre:
        story.extend(_section(7, "MITRE ATT&CK MAPPING"))
        story.append(_mitre_table(mitre))

    # ─────────────────────────────────────────────────────────────────────────
    # RECOMMENDATIONS
    # ─────────────────────────────────────────────────────────────────────────
    if recommendations:
        story.append(PageBreak())
        story.extend(_section(8, "RECOMMENDATIONS"))

        pri_map  = {0: ("P1", C["CRITICAL"]), 1: ("P1", C["CRITICAL"]),
                    2: ("P2", C["HIGH"]),     3: ("P2", C["HIGH"]),
                    4: ("P3", C["MEDIUM"])}
        rec_rows = []
        for i, rec in enumerate(recommendations):
            if isinstance(rec, dict):
                priority = rec.get("priority", "P2")
                text     = rec.get("text", str(rec))
                p_col    = C.get({"P1": "CRITICAL", "P2": "HIGH", "P3": "MEDIUM"}.get(priority, "MEDIUM"), C["MEDIUM"])
            else:
                lbl, p_col = pri_map.get(i, ("P3", C["MEDIUM"]))
                priority   = lbl
                text       = str(rec)

            rec_rows.append([
                Paragraph(f"<b>{priority}</b>",
                          ParagraphStyle("_pri", fontSize=9, fontName="Helvetica-Bold",
                                         alignment=TA_CENTER, textColor=colors.white, leading=13)),
                Paragraph(f"<b>{i+1}.</b>  {text}", STYLES["Body"]),
            ])

        rec_t = Table(rec_rows, colWidths=[CW * 0.08, CW * 0.92])
        rec_style = [
            ("GRID",          (0, 0), (-1, -1), 0.5, C["rule"]),
            ("TOPPADDING",    (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ("LEFTPADDING",   (0, 0), (-1, -1), 8),
            ("RIGHTPADDING",  (0, 0), (-1, -1), 8),
            ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ]
        for i, (rec_item) in enumerate(rec_rows):
            lbl, col = pri_map.get(i, ("P3", C["MEDIUM"]))
            rec_style.append(("BACKGROUND", (0, i), (0, i), col))
            rec_style.append(("BACKGROUND", (1, i), (1, i),
                               colors.white if i % 2 == 0 else C["row_alt"]))
        rec_t.setStyle(TableStyle(rec_style))
        story.append(rec_t)

    # ─────────────────────────────────────────────────────────────────────────
    # FOOTER NOTE
    # ─────────────────────────────────────────────────────────────────────────
    story.append(Spacer(1, SP_MD))
    story.append(HRFlowable(width=CW, thickness=0.5, color=C["rule"]))
    story.append(Spacer(1, SP_XS))
    story.append(Paragraph(
        f"This report was automatically generated by <b>Atlas SOC Intelligence Platform</b> "
        f"on {now_str}. Report ID: <b>{report_id}</b>. "
        f"All findings should be validated by a qualified security analyst before action is taken.",
        STYLES["Muted"]
    ))

    doc.build(story)
    logger.info(f"Report saved: {filepath}")
    return str(filepath)


# ── Live data helpers ──────────────────────────────────────────────────────────

def _db():
    """Lazy-import GRAPH_DATABASE so the module loads even without Neo4j."""
    from AtlasTooling.llm_tools.database_query import GRAPH_DATABASE
    return GRAPH_DATABASE


def _scope(devices: list | None, os: str | None) -> str:
    """Lazy-import the shared scope-filter builder — same one the broad-sweep
    Neo4j tools use, so a scoped report mirrors a scoped investigation exactly."""
    from AtlasTooling.llm_tools.database_query import _scope_filter
    return _scope_filter(devices, os)


def _q(cypher: str) -> list:
    try:
        return _db().query(query=cypher) or []
    except Exception as e:
        logger.warning(f"Query failed: {e}")
        return []


def _fetch_live_data(devices: list | None = None, os: str | None = None) -> dict:
    """Run all relevant Neo4j queries and return structured real data.

    When `devices`/`os` are given (the analyst's active investigation scope),
    every query is confined to that subset via the same `_scope_filter` join
    pattern the broad-sweep chat tools use — so a scoped report reflects
    exactly what's on screen, not the whole graph."""
    scope = _scope(devices, os)

    # ── Devices & Users ───────────────────────────────────────────────────────
    devices_rows = _q(f"""
        MATCH (d:DEVICE)
        WHERE true{scope}
        RETURN DISTINCT d.agent_name AS name, d.agent_ip AS ip, d.os AS os
        ORDER BY d.agent_name LIMIT 50
    """)
    users = _q(f"""
        MATCH (u:USER)-[:USES]->(d:DEVICE)
        WHERE true{scope}
        RETURN DISTINCT u.full_name AS user, u.username AS username,
               COLLECT(DISTINCT d.agent_name) AS devices
        ORDER BY u.full_name LIMIT 50
    """)
    priv_users = _q(f"""
        MATCH (u:USER)-[:USES]->(d:DEVICE)
        WHERE (u.full_name CONTAINS 'SYSTEM'
           OR u.full_name CONTAINS 'Administrator'
           OR u.full_name CONTAINS 'NT AUTHORITY'){scope}
        RETURN DISTINCT u.full_name AS user, COUNT(DISTINCT d) AS device_count
        ORDER BY device_count DESC LIMIT 10
    """)

    # ── Suspicious Processes ──────────────────────────────────────────────────
    proc_join = "MATCH (d:DEVICE)-[:SPAWNS]->(p:PROCESS)" if scope else "MATCH (p:PROCESS)"
    susp_procs = _q(f"""
        {proc_join}
        WHERE (p.process_name IN ['powershell.exe','cmd.exe','SecEdit.exe','wmic.exe',
              'rundll32.exe','regsvcs.exe','certutil.exe','mshta.exe','cscript.exe',
              'wscript.exe','bitsadmin.exe','regsvr32.exe']
           OR p.command_line CONTAINS '-enc'
           OR p.command_line CONTAINS 'iex'
           OR p.command_line CONTAINS 'downloadstring'
           OR p.command_line CONTAINS 'bypass'){scope}
        RETURN DISTINCT p.process_name AS process, p.process_pid AS pid,
               p.command_line AS command, p.parent_name AS parent
        ORDER BY p.process_pid DESC LIMIT 25
    """)
    proc_anomalies = _q(f"""
        {proc_join}
        WHERE ((p.process_name = 'powershell.exe' AND (
                toLower(p.command_line) CONTAINS '-enc' OR
                toLower(p.command_line) CONTAINS 'iex' OR
                toLower(p.command_line) CONTAINS 'downloadstring' OR
                toLower(p.command_line) CONTAINS 'bypass'))
           OR p.process_name IN ['mshta.exe','regsvcs.exe','secedit.exe']
           OR (p.process_name = 'certutil.exe' AND
               toLower(p.command_line) CONTAINS 'urlcache')){scope}
        RETURN p.process_name AS process, p.process_pid AS pid,
               p.command_line AS command, p.parent_name AS parent
        ORDER BY p.process_pid DESC LIMIT 20
    """)

    # ── Network — joined through DEVICE.agent_ip when scoped, since
    # NETWORK_CONNECTION carries no direct device relationship ──────────────────
    if scope:
        anom_net = _q(f"""
            MATCH (d:DEVICE)
            WHERE true{scope}
            WITH collect(d.agent_ip) AS ips
            MATCH (nc:NETWORK_CONNECTION)
            WHERE nc.source_ip IN ips AND NOT nc.destination_port IN
                  [80,443,22,53,3389,8080,8443,3306,5432,25,110,143,389,445,123,161,636,1433,1521,27017]
            RETURN DISTINCT nc.source_ip AS src_ip, nc.destination_ip AS dst_ip,
                   nc.destination_port AS dst_port, nc.transport AS protocol,
                   COUNT(*) AS cnt
            ORDER BY cnt DESC LIMIT 20
        """)
    else:
        anom_net = _q("""
            MATCH (nc:NETWORK_CONNECTION)
            WHERE NOT nc.destination_port IN [80,443,22,53,3389,8080,8443,
                  3306,5432,25,110,143,389,445,123,161,636,1433,1521,27017]
            RETURN DISTINCT nc.source_ip AS src_ip, nc.destination_ip AS dst_ip,
                   nc.destination_port AS dst_port, nc.transport AS protocol,
                   COUNT(*) AS cnt
            ORDER BY cnt DESC LIMIT 20
        """)

    # ── Files — joined through DEVICE→PROCESS→FILE when scoped ──────────────────
    if scope:
        susp_files = _q(f"""
            MATCH (d:DEVICE)-[:SPAWNS]->(p:PROCESS)-[:CREATED_FILE|EXECUTED|LOADED_DLL]->(f:FILE)
            WHERE (f.extension IN ['ps1','vbs','bat','cmd','scr','hta','js']
               OR toLower(f.path) CONTAINS '\\\\temp\\\\'
               OR toLower(f.path) CONTAINS '/tmp/'){scope}
            RETURN DISTINCT f.name AS filename, f.path AS path, f.extension AS ext
            LIMIT 20
        """)
    else:
        susp_files = _q("""
            MATCH (f:FILE)
            WHERE f.extension IN ['ps1','vbs','bat','cmd','scr','hta','js']
               OR toLower(f.path) CONTAINS '\\\\temp\\\\'
               OR toLower(f.path) CONTAINS '/tmp/'
            RETURN DISTINCT f.name AS filename, f.path AS path, f.extension AS ext
            LIMIT 20
        """)

    # ── Lateral Movement ──────────────────────────────────────────────────────
    lateral = _q(f"""
        MATCH (u:USER)-[:USES]->(d:DEVICE)
        WHERE true{scope}
        WITH u, COUNT(DISTINCT d) AS dev_count
        WHERE dev_count > 1
        RETURN u.full_name AS user, dev_count
        ORDER BY dev_count DESC LIMIT 5
    """)

    # ── High-risk correlations ────────────────────────────────────────────────
    lolbin_users = _q(f"""
        MATCH (u:USER)-[:USES]->(d:DEVICE)-[:SPAWNS]->(p:PROCESS)
        WHERE (p.process_name IN ['powershell.exe','cmd.exe','wmic.exe','rundll32.exe',
              'certutil.exe','mshta.exe','cscript.exe','wscript.exe','bitsadmin.exe']){scope}
        RETURN DISTINCT u.full_name AS user, d.agent_name AS device, d.agent_ip AS ip,
               COLLECT(DISTINCT p.process_name) AS lolbins,
               COUNT(DISTINCT p) AS lolbin_count
        ORDER BY lolbin_count DESC LIMIT 10
    """)

    return {
        "devices":       devices_rows,
        "users":         users,
        "priv_users":    priv_users,
        "susp_procs":    susp_procs,
        "proc_anomalies":proc_anomalies,
        "anom_net":      anom_net,
        "susp_files":    susp_files,
        "lateral":       lateral,
        "lolbin_users":  lolbin_users,
    }


def _derive_report_data(raw: dict, title: str, devices: list | None = None, os: str | None = None) -> dict:
    """Convert raw Neo4j rows into structured report sections.

    `devices`/`os` (when given) describe the scope the data was already
    confined to in `_fetch_live_data` — surfaced in the summary so an analyst
    reading the PDF later can see at a glance whether it covers the full
    estate or a filtered subset."""
    from datetime import timezone
    now = datetime.now(timezone.utc)
    findings = []
    iocs      = []
    assets    = set()
    recs      = []

    # ── Affected assets ───────────────────────────────────────────────────────
    for d in raw["devices"]:
        if d.get("name"):
            assets.add(d["name"])
        if d.get("ip"):
            assets.add(d["ip"])
    for u in raw["users"]:
        if u.get("user"):
            assets.add(u["user"])

    # ── Finding: LOLBin / encoded PowerShell ─────────────────────────────────
    if raw["proc_anomalies"]:
        indicators = []
        for r in raw["proc_anomalies"][:6]:
            cmd = (r.get("command") or "")[:120]
            indicators.append(f"[PID {r.get('pid','?')}] {r.get('process','?')} ← {r.get('parent','?')}")
            if cmd:
                indicators.append(f"  CMD: {cmd}")
            if r.get("process"):
                iocs.append({"type": "PROCESS", "value": r["process"],
                             "source": "Process Anomalies"})
        findings.append({
            "title":          "Malicious Process / LOLBin Execution Detected",
            "severity":       "CRITICAL" if len(raw["proc_anomalies"]) > 3 else "HIGH",
            "description":    (
                f"{len(raw['proc_anomalies'])} process anomaly(ies) detected matching known "
                "LOLBin / encoded-command signatures. Processes include "
                + ", ".join({r.get('process','?') for r in raw['proc_anomalies']}) + "."
            ),
            "indicators":     indicators,
            "recommendation": "Isolate affected hosts, terminate suspicious processes, and review parent process chains.",
            "mitre":          "T1059 - Command and Scripting Interpreter",
        })
        recs.append("Isolate devices running LOLBin/encoded PowerShell and perform forensic capture.")

    # ── Finding: Anomalous network connections ────────────────────────────────
    if raw["anom_net"]:
        net_indicators = []
        for r in raw["anom_net"][:8]:
            net_indicators.append(
                f"{r.get('src_ip','?')} → {r.get('dst_ip','?')}:{r.get('dst_port','?')}"
                f" ({r.get('protocol','?')}) × {r.get('cnt',0)}"
            )
            if r.get("dst_ip"):
                iocs.append({"type": "IP",   "value": r["dst_ip"],
                             "source": "Network Threat Map"})
            if r.get("src_ip"):
                assets.add(r["src_ip"])
        findings.append({
            "title":          "Anomalous Outbound Network Connections",
            "severity":       "HIGH",
            "description":    (
                f"{len(raw['anom_net'])} connection(s) to non-standard ports detected. "
                "These may indicate C2 communication, data exfiltration, or port scanning."
            ),
            "indicators":     net_indicators,
            "recommendation": "Block destination IPs at the firewall and investigate originating hosts.",
            "mitre":          "T1071 - Application Layer Protocol",
        })
        recs.append("Block flagged destination IPs at the perimeter firewall immediately.")

    # ── Finding: Suspicious files ─────────────────────────────────────────────
    if raw["susp_files"]:
        file_indicators = [
            f"{r.get('filename','?')} ({r.get('ext','?')}) — {r.get('path','?')}"
            for r in raw["susp_files"][:8]
        ]
        for r in raw["susp_files"]:
            if r.get("filename"):
                iocs.append({"type": "FILE", "value": r["filename"],
                             "source": "Suspicious File Scan"})
        findings.append({
            "title":          "Suspicious Script / Executable Files Identified",
            "severity":       "HIGH",
            "description":    (
                f"{len(raw['susp_files'])} file(s) with suspicious extensions (ps1, vbs, bat, "
                "hta, js) or in temporary directories found on monitored systems."
            ),
            "indicators":     file_indicators,
            "recommendation": "Quarantine the files, submit for sandbox analysis, and identify the process that created them.",
            "mitre":          "T1204 - User Execution: Malicious File",
        })
        recs.append("Quarantine all script files found in Temp/tmp directories for sandbox analysis.")

    # ── Finding: Lateral movement ─────────────────────────────────────────────
    if raw["lateral"]:
        lat_indicators = [
            f"{r.get('user','?')} — active on {r.get('dev_count','?')} device(s)"
            for r in raw["lateral"]
        ]
        for r in raw["lateral"]:
            if r.get("user"):
                assets.add(r["user"])
        findings.append({
            "title":          "Potential Lateral Movement Detected",
            "severity":       "HIGH",
            "description":    (
                f"{len(raw['lateral'])} user account(s) found active on multiple devices "
                "simultaneously, a pattern consistent with credential theft and lateral movement."
            ),
            "indicators":     lat_indicators,
            "recommendation": "Reset credentials for flagged accounts and audit logon events across devices.",
            "mitre":          "T1021 - Remote Services",
        })
        recs.append("Reset credentials for all users flagged as active on multiple devices.")

    # ── Finding: Privileged account abuse ─────────────────────────────────────
    if raw["priv_users"]:
        findings.append({
            "title":          "Privileged Account Activity Detected",
            "severity":       "MEDIUM",
            "description":    (
                f"{len(raw['priv_users'])} privileged account(s) (SYSTEM, Administrator, NT AUTHORITY) "
                "recorded with multi-device activity."
            ),
            "indicators":     [
                f"{r.get('user','?')} — {r.get('device_count','?')} device(s)"
                for r in raw["priv_users"]
            ],
            "recommendation": "Audit all privileged account activity and enforce least-privilege policy.",
            "mitre":          "T1078 - Valid Accounts",
        })
        recs.append("Audit privileged account usage and enforce least-privilege access controls.")

    # ── LOLBin user correlation ───────────────────────────────────────────────
    if raw["lolbin_users"]:
        for r in raw["lolbin_users"]:
            if r.get("user"):  assets.add(r["user"])
            if r.get("device"): assets.add(r["device"])
            if r.get("ip"):     assets.add(r["ip"])

    # ── Overall severity ──────────────────────────────────────────────────────
    sevs = [f.get("severity","LOW") for f in findings]
    overall = "CRITICAL" if "CRITICAL" in sevs else ("HIGH" if "HIGH" in sevs else "MEDIUM")

    # ── Summary ───────────────────────────────────────────────────────────────
    device_list = ", ".join(d.get("name","?") for d in raw["devices"][:5]) or "none"
    if devices or os:
        scope_bits = []
        if devices:
            scope_bits.append(f"devices {', '.join(devices)}")
        if os:
            scope_bits.append(f"OS = {os}")
        scope_note = (
            f"SCOPE: this report is confined to the analyst's active investigation "
            f"view ({' / '.join(scope_bits)}) — it does not cover the full graph. "
        )
    else:
        scope_note = "SCOPE: full-graph sweep — no investigation filter was active. "
    summary = (
        scope_note +
        f"Automated threat analysis completed at {now.strftime('%Y-%m-%d %H:%M')} UTC. "
        f"{len(raw['devices'])} device(s) and {len(raw['users'])} user account(s) are in scope. "
        f"Devices covered: {device_list}. "
        f"{len(findings)} finding(s) were identified across process, network, file, and account dimensions. "
        + (f"{len(raw['proc_anomalies'])} process anomaly(ies) match LOLBin/encoded-command signatures. " if raw['proc_anomalies'] else "")
        + (f"{len(raw['anom_net'])} anomalous outbound connection(s) to non-standard ports were detected. " if raw['anom_net'] else "")
        + "All findings are derived directly from the Neo4j threat graph and require analyst validation."
    )

    # ── Default recs if nothing was found ─────────────────────────────────────
    if not recs:
        recs = ["No critical threats detected. Continue routine monitoring and patching."]
    if not findings:
        findings = [{
            "title":          "No Active Threats Detected",
            "severity":       "INFO",
            "description":    "All queried indicators returned no matches in the current graph state.",
            "indicators":     [],
            "recommendation": "Continue monitoring. Ingest fresh SIEM logs to update the graph.",
            "mitre":          "N/A",
        }]

    # ── Risk score ────────────────────────────────────────────────────────────
    critical_c = sum(1 for f in findings if f.get("severity") == "CRITICAL")
    high_c     = sum(1 for f in findings if f.get("severity") == "HIGH")
    score = min(100, critical_c * 35 + high_c * 20 + len(findings) * 5)

    return {
        "title":            title,
        "summary":          summary,
        "findings":         findings,
        "iocs":             iocs,
        "affected_assets":  sorted(assets),
        "recommendations":  recs,
        "timeline":         [],   # populated from events if available
        "mitre":            [
            {"id": f.get("mitre","").split(" - ")[0],
             "name": f.get("mitre","").split(" - ")[-1],
             "tactic": "Execution",
             "finding": f.get("title","")}
            for f in findings if f.get("mitre") and " - " in f.get("mitre","")
        ],
        "risk_score":       f"{score}/100",
        "mttd":             "N/A",
        "mttr":             "Pending",
    }


# ── LangChain Tool ─────────────────────────────────────────────────────────────

@tool("generate_threat_report")
def generate_threat_report(
    title: str,
    summary: str,
    findings: list = None,
    iocs: list = None,
    affected_assets: str = "",
    recommendations: str = "",
    timeline: list = None,
    mitre: list = None,
    mttd: str = "N/A",
    mttr: str = "N/A",
    risk_score: str = "N/A",
) -> str:
    """Generate a professional SOC threat analysis PDF report with KPIs, severity charts,
    findings, IOCs, timeline, MITRE ATT&CK mapping, and recommendations.
    Call this tool directly with real data — do NOT write code to call it.

    Only `title` and `summary` are required; every other argument is optional but
    strongly recommended — always include `findings`, `iocs`, `affected_assets`, and
    `recommendations` when you have them so the report is detailed. Missing fields
    default to empty and the report still generates.

    Args:
        title: Report title (e.g. 'User Device Compliance Report — 2024-04-13')
        summary: Executive summary paragraph (3-6 sentences describing what was found)
        findings: List of finding objects. Each object: {title: str, severity: str (CRITICAL/HIGH/MEDIUM/LOW/INFO), description: str, indicators: [str], recommendation: str, mitre: str}
        iocs: List of IOC objects. Each: {type: str (IP/DOMAIN/HASH/FILE/PROCESS/USER), value: str, source: str}
        affected_assets: Comma-separated asset names (e.g. 'DESKTOP-7X,john.doe,192.0.2.55')
        recommendations: Newline-separated recommendations ordered most critical first
        timeline: List of timeline events. Each: {timestamp: str, event: str, source: str}
        mitre: List of MITRE ATT&CK entries. Each: {id: str, name: str, tactic: str, finding: str}
        mttd: Mean time to detect (e.g. '2h 30m' or 'N/A')
        mttr: Mean time to respond (e.g. '4h' or 'Pending')
        risk_score: Overall risk score string (e.g. '72/100' or 'HIGH')
    """
    try:
        findings     = _safe_json(findings,  [])
        iocs         = _safe_json(iocs,       [])
        timeline     = _safe_json(timeline,   [])
        mitre        = _safe_json(mitre,      [])

        assets = [a.strip() for a in (affected_assets or "").split(",") if a.strip()]
        recs   = [r.strip() for r in (recommendations or "").split("\n") if r.strip()]

        filepath = build_pdf(
            title=title,
            summary=summary,
            findings=findings,
            iocs=iocs,
            affected_assets=assets,
            recommendations=recs,
            timeline=timeline,
            mitre=mitre,
            mttd=mttd,
            mttr=mttr,
            risk_score=risk_score,
        )

        filename = Path(filepath).name
        return json.dumps({
            "status":   "success",
            "filepath": filepath,
            "filename": filename,
            "message":  f"Report '{title}' generated successfully.",
        })

    except Exception as e:
        logger.exception(f"Report generation failed: {e}")
        return json.dumps({"status": "error", "message": str(e)})


@tool("create_soc_report")
def create_soc_report(
    title: str = "Atlas SOC Threat Analysis Report",
    devices: list[str] | None = None,
    os: str | None = None,
) -> str:
    """Generate a SOC threat analysis PDF by querying the live Neo4j graph for REAL data.
    Use this tool whenever the user asks for a report, PDF, or threat summary.
    It automatically gathers devices, users, processes, network connections, suspicious files,
    and lateral movement from the graph — no manual data collection needed.

    Args:
        title: Optional custom report title.
        devices: Optional — confine the report to these device agent_names. When an
            active investigation scope is set, pass its devices here so the PDF
            reflects exactly what the analyst is looking at, not the whole graph.
        os: Optional — confine the report to devices running this OS.
    """
    try:
        raw  = _fetch_live_data(devices=devices, os=os)
        data = _derive_report_data(raw, title, devices=devices, os=os)

        filepath = build_pdf(
            title            = data["title"],
            summary          = data["summary"],
            findings         = data["findings"],
            iocs             = data["iocs"],
            affected_assets  = data["affected_assets"],
            recommendations  = data["recommendations"],
            timeline         = data["timeline"],
            mitre            = data["mitre"],
            mttd             = data["mttd"],
            mttr             = data["mttr"],
            risk_score       = data["risk_score"],
        )

        filename = Path(filepath).name
        finding_summary = ", ".join(
            f"{f['severity']}: {f['title']}" for f in data["findings"]
        )
        return json.dumps({
            "status":   "success",
            "filepath": filepath,
            "filename": filename,
            "message":  (
                f"Report generated from live graph data. "
                f"{len(data['findings'])} finding(s): {finding_summary}. "
                f"Risk score: {data['risk_score']}."
            ),
        })
    except Exception as e:
        logger.exception(f"create_soc_report failed: {e}")
        return json.dumps({"status": "error", "message": str(e)})
