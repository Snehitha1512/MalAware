"""PDF version of the analysis report (reportlab, pure Python, no system libraries)."""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
                                KeepTogether)

TEAL = colors.HexColor("#1F5F63")
INK = colors.HexColor("#0B2530")
MUTED = colors.HexColor("#5B7480")
VERDICT_COLORS = {
    "Benign": colors.HexColor("#0F9F6E"),
    "Malicious": colors.HexColor("#D6284A"),
    "Inconclusive": colors.HexColor("#C77A07"),
}
PDF_CALL_ROWS = 200


def _t(value) -> str:
    """Helvetica only has Latin-1 glyphs: replace anything else, then escape markup."""
    s = "" if value is None else str(value)
    return escape(s.encode("latin-1", "replace").decode("latin-1"))


def _size(n: int) -> str:
    return f"{n / 1024 / 1024:.2f} MB" if n >= 1024 * 1024 else f"{n / 1024:.1f} KB"


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, 10 * mm, "MalAware - research-oriented analysis report, not an antivirus verdict")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_pdf(report: dict, dest: Path) -> Path:
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Title"], fontName="Helvetica-Bold", fontSize=22,
                        leading=28, textColor=INK, alignment=0, spaceAfter=4)
    sub = ParagraphStyle("sub", parent=ss["Normal"], fontSize=9.5, textColor=MUTED, spaceAfter=10)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontName="Helvetica-Bold", fontSize=13,
                        textColor=TEAL, spaceBefore=14, spaceAfter=6)
    body = ParagraphStyle("body", parent=ss["Normal"], fontSize=9.5, leading=13.5, textColor=INK)
    mono = ParagraphStyle("mono", parent=body, fontName="Courier", fontSize=8.5, leading=11)
    cell = ParagraphStyle("cell", parent=body, fontSize=8.5, leading=11)

    doc = SimpleDocTemplate(str(dest), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=18 * mm,
                            title=f"MalAware report {report['id']}", author="MalAware")
    story = []
    verdict = report["verdict"]
    vcol = VERDICT_COLORS.get(verdict, MUTED)

    story += [Paragraph("MalAware analysis report", h1),
              Paragraph(f"Scan {_t(report['id'])} &middot; generated "
                        f"{datetime.now().strftime('%d %b %Y, %H:%M')}", sub)]

    # Verdict banner
    score_txt = (f"Model score (malware probability): {report['score']:.0%}"
                 if report.get("score") is not None else "No model score for this analysis mode")
    white_small = ParagraphStyle("ws", parent=body, textColor=colors.white, fontSize=8.5, leading=12)
    white_big = ParagraphStyle("wb", parent=body, textColor=colors.white, fontName="Helvetica-Bold",
                               fontSize=24, leading=30)
    white_body = ParagraphStyle("wbody", parent=body, textColor=colors.white, leading=14)
    banner = Table(
        [[[Paragraph("CLASSIFICATION", white_small), Paragraph(_t(verdict), white_big)],
          [Paragraph(_t(report.get("summary", "")), white_body), Spacer(1, 6),
           Paragraph(_t(score_txt), white_body)]]],
        colWidths=[55 * mm, 119 * mm])
    banner.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), vcol),
                                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                                ("TOPPADDING", (0, 0), (-1, -1), 12),
                                ("BOTTOMPADDING", (0, 0), (-1, -1), 12)]))
    story += [banner]

    # File details
    fi = report.get("file_info", {})
    rows = [["File name", report["file_name"]],
            ["Scan ID", report["id"]],
            ["Type", fi.get("type", "-")],
            ["Size", _size(report["size_bytes"])],
            ["Submitted", report["created_at"].replace("T", " ").replace("+00:00", " UTC")],
            ["Analysis mode", report.get("mode_label", "-")]]
    if fi.get("machine"):
        rows.append(["Architecture", fi["machine"]])
    if fi.get("format"):
        rows.append(["Input format", fi["format"]])
    if fi.get("pages") is not None:
        rows.extend([["Pages", fi.get("pages")], ["PDF version", fi.get("pdf_version", "-")]])
    story += [Paragraph("File details", h2),
              Table([[Paragraph(f"<b>{_t(k)}</b>", cell), Paragraph(_t(v), cell)] for k, v in rows]
                    + [[Paragraph("<b>SHA-256</b>", cell), Paragraph(_t(report["sha256"]), mono)]],
                    colWidths=[32 * mm, 142 * mm],
                    style=TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#D5E2E5")),
                                      ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                      ("TOPPADDING", (0, 0), (-1, -1), 4),
                                      ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))]

    # Model output (API-call text and dynamic VMware routes)
    pred = report.get("prediction")
    if pred and pred.get("malware_probability") is not None:
        story.append(Paragraph("Classification detail", h2))
        mrows = [["Benign probability", f"{pred['benign_probability']:.1%}"],
                 ["Malware probability", f"{pred['malware_probability']:.1%}"]]
        fam = pred.get("family")
        if fam:
            mrows.append(["Predicted malware family", f"{fam['label']} ({fam['confidence']:.0%})"])
            mrows.append(["Runner-up families", ", ".join(
                f"{t['label']} {t['probability']:.0%}" for t in fam["top"][1:]) or "-"])
        inp = pred.get("input")
        if inp:
            mrows.append(["API calls analysed", f"{inp['api_calls_used']} of {inp['api_calls_total']}"])
            mrows.append(["Maximum model input", inp.get("max_api_calls", "-")])
            mrows.append(["Unknown API names", f"{inp.get('unknown_tokens', 0)} ({inp.get('unknown_ratio', 0):.1%})"])
            unknown_examples = inp.get("unknown_examples") or []
            if unknown_examples:
                mrows.append(["Unknown API examples", ", ".join(unknown_examples)])
        thresholds = pred.get("thresholds")
        if thresholds:
            mrows.append(["Malware threshold", f"{thresholds.get('malware_threshold', 0):.0%}"])
            mrows.append(["Inconclusive band", f"± {thresholds.get('inconclusive_band', 0):.0%}"])
        story.append(Table([[Paragraph(f"<b>{_t(k)}</b>", cell), Paragraph(_t(v), cell)] for k, v in mrows],
                           colWidths=[52 * mm, 122 * mm],
                           style=TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#D5E2E5")),
                                             ("TOPPADDING", (0, 0), (-1, -1), 4),
                                             ("BOTTOMPADDING", (0, 0), (-1, -1), 4)])))
        if fam and fam.get("note"):
            story += [Spacer(1, 4), Paragraph(f"<i>{_t(fam['note'])}</i>", body)]
        if pred.get("reason"):
            story += [Spacer(1, 4), Paragraph(_t(pred["reason"]), body)]
    elif pred and pred.get("reason"):
        story += [Paragraph("Classification detail", h2), Paragraph(_t(pred["reason"]), body)]

    pdf_data = report.get("pdf_analysis")
    if pdf_data:
        story.append(Paragraph("PDF static analysis", h2))
        rows = [["Metadata", f"{k}: {v or '-'}"] for k, v in pdf_data.get("metadata", {}).items()]
        rows += [["Structure", f"{k}: {v}"] for k, v in pdf_data.get("structure", {}).items()]
        rows += [["Entropy", f"{k}: {v:.3f}" if isinstance(v, (int, float)) else f"{k}: {v}"]
                 for k, v in pdf_data.get("entropy", {}).items()]
        rows += [["Indicator", f"{k}: {'Detected' if v else 'Not detected'}"]
                 for k, v in pdf_data.get("indicators", {}).items()]
        story.append(Table([[Paragraph(f"<b>{_t(k)}</b>", cell), Paragraph(_t(v), cell)] for k, v in rows],
                           colWidths=[38 * mm, 136 * mm],
                           style=TableStyle([("LINEBELOW", (0, 0), (-1, -1), 0.3, colors.HexColor("#D5E2E5")),
                                             ("TOPPADDING", (0, 0), (-1, -1), 4),
                                             ("BOTTOMPADDING", (0, 0), (-1, -1), 4)])))

    if not pdf_data:
        calls = report.get("api_calls", [])
        total = report.get("api_call_total", len(calls))
        story.append(Paragraph(f"Ordered API calls ({total:,} captured)", h2))
        if calls:
            shown = calls[:PDF_CALL_ROWS]
            data = [[Paragraph(f"<b>{h}</b>", cell) for h in ("#", "API / function", "Module", "Category")]]
            for c in shown:
                data.append([str(c["order"]), Paragraph(_t(c["api"]), mono),
                             Paragraph(_t(c.get("module") or "-"), cell), c["category"]])
            t = Table(data, colWidths=[12 * mm, 78 * mm, 50 * mm, 34 * mm], repeatRows=1)
            t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E3F0F0")),
                                   ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                                   ("ROWBACKGROUNDS", (0, 1), (-1, -1),
                                    [colors.white, colors.HexColor("#F5FAFA")]),
                                   ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                   ("TOPPADDING", (0, 0), (-1, -1), 2.5),
                                   ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5)]))
            story.append(t)
            if total > len(shown):
                story += [Spacer(1, 4),
                          Paragraph(f"<i>Showing the first {len(shown)} of {total:,} calls.</i>", body)]
        else:
            story.append(Paragraph("No API calls were recorded.", body))

        story.append(KeepTogether([
            Paragraph("Interpretation note", h2),
            Paragraph("No single API call proves malware: legitimate software uses the same Windows APIs. "
                      "Read the classification together with the behavioural evidence. This is a "
                      "research-oriented report, not an antivirus verdict.", body)]))
    else:
        story.append(KeepTogether([
            Paragraph("Interpretation note", h2),
            Paragraph("Suspicious PDF elements and high entropy are indicators, not proof of malicious intent. "
                      "PDF content was inspected statically and never executed. This is a research-oriented "
                      "report, not an antivirus verdict.", body)]))

    dest.parent.mkdir(parents=True, exist_ok=True)
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return dest
