"""
pdf_report.py
-------------
Generates downloadable PDF Safety Reports for individual scan records using ReportLab.
"""

from __future__ import annotations

import io
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


def _risk_color(level: str):
    if level == "Safe":
        return colors.HexColor("#059669")
    if level == "Suspicious":
        return colors.HexColor("#d97706")
    return colors.HexColor("#dc2626")


def build_scan_pdf(scan_row: dict[str, Any], result: dict[str, Any]) -> bytes:
    """Build a polished single-scan PDF report and return raw PDF bytes."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=1.8 * cm,
        rightMargin=1.8 * cm,
        topMargin=1.6 * cm,
        bottomMargin=1.6 * cm,
        title=f"ShieldGuard Scan Report #{scan_row['id']}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "SGTitle",
        parent=styles["Heading1"],
        fontSize=20,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=4,
    )
    sub_style = ParagraphStyle(
        "SGSub",
        parent=styles["Normal"],
        fontSize=9.5,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14,
    )
    h2_style = ParagraphStyle(
        "SGH2",
        parent=styles["Heading2"],
        fontSize=12.5,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "SGBody",
        parent=styles["Normal"],
        fontSize=9.2,
        leading=13,
        textColor=colors.HexColor("#1e293b"),
    )
    small_style = ParagraphStyle(
        "SGSmall",
        parent=styles["Normal"],
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#64748b"),
    )

    def esc(text: Any) -> str:
        s = "" if text is None else str(text)
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    elements = []
    elements.append(Paragraph("ShieldGuard — Digital Safety Scan Report", title_style))
    elements.append(
        Paragraph(
            f"Report ID: #{esc(scan_row['id'])} &nbsp;|&nbsp; Type: {esc(scan_row['scan_type'])} &nbsp;|&nbsp; Date: {esc(scan_row['created_at'])}",
            sub_style,
        )
    )

    # Summary Banner Table
    risk_level = str(result.get("risk_level", scan_row["risk_level"]))
    risk_score = int(result.get("risk_score", scan_row["risk_score"]))
    badge_color = _risk_color(risk_level)

    summary_data = [
        [
            Paragraph(f"<b>Verdict:</b> {esc(risk_level)}", ParagraphStyle("V", parent=body_style, fontSize=13, textColor=colors.white)),
            Paragraph(f"<b>Risk Score: {risk_score} / 100</b>", ParagraphStyle("S", parent=body_style, fontSize=13, textColor=colors.white, alignment=2)),
        ]
    ]
    summary_table = Table(summary_data, colWidths=[10.5 * cm, 6.9 * cm])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), badge_color),
                ("PADDING", (0, 0), (-1, -1), 12),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    elements.append(summary_table)
    elements.append(Spacer(1, 10))

    # Submitted Input Preview
    elements.append(Paragraph("Submitted Input Preview", h2_style))
    preview_table = Table([[Paragraph(esc(scan_row["input_preview"]), body_style)]], colWidths=[17.4 * cm])
    preview_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
                ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#cbd5e1")),
                ("PADDING", (0, 0), (-1, -1), 9),
            ]
        )
    )
    elements.append(preview_table)

    # ML Hybrid Summary (if present)
    ml_info = result.get("ml_analysis")
    if isinstance(ml_info, dict) and ml_info.get("available"):
        elements.append(Paragraph("Hybrid Machine Learning Assessment", h2_style))
        elements.append(
            Paragraph(
                f"Model: <b>{esc(ml_info.get('model_name', 'TF-IDF + LogisticRegression'))}</b> &nbsp;|&nbsp; "
                f"Predicted Scam Probability: <b>{esc(ml_info.get('scam_probability_pct', 0))}%</b> &nbsp;|&nbsp; "
                f"Rule Score: <b>{esc(result.get('rule_score', risk_score))}</b> &nbsp;|&nbsp; "
                f"Combined Score: <b>{risk_score}</b>",
                body_style,
            )
        )

    # Detected Risk Factors Table
    elements.append(Paragraph("Detected Risk Factors", h2_style))
    reasons = result.get("reasons") or []
    if reasons:
        rows = [[Paragraph("<b>Category</b>", body_style), Paragraph("<b>Details</b>", body_style), Paragraph("<b>Pts</b>", body_style)]]
        for r in reasons:
            rows.append(
                [
                    Paragraph(esc(r.get("category", "")), body_style),
                    Paragraph(esc(r.get("detail", "")), body_style),
                    Paragraph(f"+{esc(r.get('points', 0))}", body_style),
                ]
            )
        r_table = Table(rows, colWidths=[4.6 * cm, 11.2 * cm, 1.6 * cm], repeatRows=1)
        r_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 7),
                ]
            )
        )
        elements.append(r_table)
    else:
        elements.append(Paragraph("No major risk factors were flagged by the analysis engine.", body_style))

    # Parsed URL / QR metadata if present
    parsed = result.get("parsed")
    if isinstance(parsed, dict) and parsed:
        elements.append(Paragraph("Parsed Technical Metadata", h2_style))
        meta_rows = [[Paragraph(f"<b>{esc(k.replace('_', ' ').title())}</b>", body_style), Paragraph(esc(v), body_style)] for k, v in parsed.items()]
        m_table = Table(meta_rows, colWidths=[4.6 * cm, 12.8 * cm])
        m_table.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                    ("PADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        elements.append(m_table)

    # Recommendations
    recs = result.get("recommendations") or []
    if recs:
        elements.append(Paragraph("Recommended Actions", h2_style))
        for rec in recs:
            elements.append(Paragraph(f"&bull; {esc(rec)}", body_style))
            elements.append(Spacer(1, 2))

    # Disclaimer Footer
    elements.append(Spacer(1, 18))
    elements.append(
        Paragraph(
            esc(result.get("disclaimer", "Disclaimer: Risk scores are heuristic estimates, not guarantees of safety or fraud.")),
            small_style,
        )
    )
    elements.append(Spacer(1, 4))
    elements.append(
        Paragraph(
            "Emergency Cyber Crime Helpline (India): 1930 | Official Portal: cybercrime.gov.in",
            small_style,
        )
    )

    doc.build(elements)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    return pdf_bytes
