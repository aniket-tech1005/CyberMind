import io
from typing import Any, Dict, List
from reportlab.lib import colors
from reportlab.lib.pagesizes import LETTER
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _safe_text(val: Any) -> str:
    text = str(val or "")
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def generate_incident_pdf(
    report: Dict[str, Any],
    agent_trail: List[Dict[str, Any]],
) -> bytes:
    """Render a structured CyberMind incident report into PDF bytes using ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=LETTER,
        rightMargin=42,
        leftMargin=42,
        topMargin=42,
        bottomMargin=42,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CyberTitle",
        parent=styles["Heading1"],
        fontSize=16,
        textColor=colors.HexColor("#0F172A"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "CyberH2",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#0369A1"),
        spaceBefore=10,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "CyberBody",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13,
        textColor=colors.HexColor("#1E293B"),
    )
    demo_style = ParagraphStyle(
        "DemoBanner",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.white,
        backColor=colors.HexColor("#B45309"),
        borderPadding=6,
        spaceAfter=8,
    )

    story: List[Any] = []

    is_demo = report.get("is_demo", False) or report.get("data_label") == "DEMO DATA"
    if is_demo:
        story.append(
            Paragraph(
                "<b>DEMO DATA</b> — This report was generated from synthetic/demo telemetry.",
                demo_style,
            )
        )

    story.append(Paragraph("CYBERMIND — Ethical Security Incident Report", title_style))
    story.append(Paragraph(_safe_text(report.get("title", "Incident Report")), body_style))
    story.append(Spacer(1, 8))

    meta_rows = [
        ["Report ID", _safe_text(report.get("report_id"))],
        ["Investigation ID", _safe_text(report.get("investigation_id"))],
        ["Created At", _safe_text(report.get("created_at"))],
        ["Created By", _safe_text(report.get("created_by"))],
        ["Severity", _safe_text(str(report.get("severity", "medium")).upper())],
        ["Approval Status", _safe_text(str(report.get("approval_status", "pending")).upper())],
        ["Data Classification", _safe_text(report.get("data_label", "USER DATA"))],
    ]
    meta_table = Table(meta_rows, colWidths=[140, 380])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(meta_table)

    finding = report.get("finding", {})

    story.append(Paragraph("1. What Happened", h2_style))
    story.append(Paragraph(_safe_text(finding.get("what_happened", "N/A")), body_style))

    story.append(Paragraph("2. Supporting Evidence", h2_style))
    for ev in finding.get("supporting_evidence", []):
        story.append(Paragraph(f"• {_safe_text(ev)}", body_style))

    story.append(Paragraph("3. Why It Is Suspicious", h2_style))
    story.append(Paragraph(_safe_text(finding.get("why_suspicious", "N/A")), body_style))

    story.append(Paragraph("4. Confidence Level", h2_style))
    story.append(
        Paragraph(_safe_text(str(finding.get("confidence_level", "medium")).upper()), body_style)
    )

    story.append(Paragraph("5. Possible False-Positive Explanations", h2_style))
    story.append(
        Paragraph(_safe_text(finding.get("possible_false_positives", "N/A")), body_style)
    )

    story.append(
        Paragraph(
            "6. Recommended Defensive Next Steps (Human Execution Outside Platform)",
            h2_style,
        )
    )
    for step in finding.get("recommended_next_steps", []):
        story.append(Paragraph(f"• {_safe_text(step)}", body_style))

    intel = report.get("threat_intel", {})
    story.append(Paragraph("Threat Intelligence Provenance", h2_style))
    story.append(
        Paragraph(
            f"<b>Label:</b> {_safe_text(intel.get('provenance', 'Unverified observation'))} | "
            f"<b>Status:</b> {_safe_text(intel.get('status', 'no intel available'))} — "
            f"{_safe_text(intel.get('message', ''))}",
            body_style,
        )
    )

    timeline = report.get("log_timeline", {})
    story.append(Paragraph("Log Timeline Summary", h2_style))
    story.append(
        Paragraph(
            f"Window: {_safe_text(timeline.get('window_start', 'N/A'))} to "
            f"{_safe_text(timeline.get('window_end', 'N/A'))} | "
            f"Events Reviewed: {_safe_text(timeline.get('total_logs_reviewed', 0))} | "
            f"Failed Events: {_safe_text(timeline.get('failed_events', 0))}",
            body_style,
        )
    )

    if agent_trail:
        story.append(Paragraph("Multi-Agent Execution Trail", h2_style))
        trail_rows = [["Agent", "Status", "Duration (ms)", "Assigned Task"]]
        for item in agent_trail:
            trail_rows.append(
                [
                    _safe_text(item.get("name")),
                    _safe_text(item.get("status")),
                    _safe_text(item.get("duration_ms", 0)),
                    _safe_text(item.get("assigned_task", ""))[:65],
                ]
            )
        trail_table = Table(trail_rows, colWidths=[110, 70, 75, 265])
        trail_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(trail_table)

    doc.build(story)
    return buffer.getvalue()
