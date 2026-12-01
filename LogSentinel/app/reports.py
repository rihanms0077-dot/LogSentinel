"""PDF and CSV reports for one scan."""

import csv
import io
import json
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from flask import Blueprint, Response, abort
from flask_login import login_required
from reportlab.graphics.charts.barcharts import HorizontalBarChart
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (KeepTogether, Paragraph, SimpleDocTemplate, Spacer,
                                Table, TableStyle)

from sentinel.remediation import get_remediation

from .incidents import build_incidents
from .main import SEVERITY_ORDER, _get_upload
from .models import StoredFinding, StoredIpRisk

bp = Blueprint("reports", __name__)

# Text in a log is written by whoever sent the request, so it is untrusted.
# A spreadsheet treats a cell starting with = + - @ as a formula.
FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(value) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(FORMULA_STARTS) else text


def pdf_text(value, limit=None) -> str:
    """Make untrusted text safe for a PDF paragraph: no markup, only characters
    the built-in font can draw, and no overlong lines."""
    text = "" if value is None else str(value)
    text = text.encode("latin-1", "replace").decode("latin-1")
    if limit and len(text) > limit:
        text = text[:limit] + " ..."
    return escape(text)


def _findings(upload):
    items = StoredFinding.query.filter_by(upload_id=upload.id).all()
    items.sort(key=lambda f: (f.status == "false_positive",
                              SEVERITY_ORDER.get(f.severity, 3), -f.points, f.ip))
    return items


@bp.route("/uploads/<int:upload_id>/findings.csv")
@login_required
def findings_csv(upload_id):
    upload = _get_upload(upload_id)
    if upload.status != "done":
        abort(404)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["ip", "finding", "severity", "requests", "points", "first_seen",
                     "last_seen", "mitre_id", "mitre_technique", "review_status",
                     "review_note", "first_evidence_line"])
    for f in _findings(upload):
        evidence = f.evidence
        writer.writerow([csv_safe(x) for x in (
            f.ip, f.name, f.severity, f.count, f.points, f.first_seen, f.last_seen,
            f.mitre_id, f.mitre_name, f.status, f.review_note,
            evidence[0] if evidence else "")])
    name = f"logsentinel-findings-{upload.id}.csv"
    return Response("﻿" + out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


def _bar_chart(items, width, height, bar_color):
    """items: list of (label, value). Returns a reportlab Drawing."""
    drawing = Drawing(width, height)
    chart = HorizontalBarChart()
    chart.x, chart.y = 150, 10
    chart.width, chart.height = width - 170, height - 20
    chart.data = [[v for _, v in items][::-1]]
    chart.categoryAxis.categoryNames = [pdf_text(l, 34) for l, _ in items][::-1]
    chart.categoryAxis.labels.fontSize = 8
    chart.categoryAxis.labels.fontName = "Helvetica"
    chart.valueAxis.labels.fontName = "Helvetica"
    chart.categoryAxis.labels.boxAnchor = "e"
    chart.categoryAxis.labels.dx = -4
    chart.valueAxis.valueMin = 0
    chart.valueAxis.labels.fontSize = 8
    chart.bars[0].fillColor = bar_color
    chart.bars[0].strokeColor = None
    chart.barSpacing = 3
    drawing.add(chart)
    return drawing


@bp.route("/uploads/<int:upload_id>/report.pdf")
@login_required
def report_pdf(upload_id):
    upload = _get_upload(upload_id)
    if upload.status != "done":
        abort(404)
    findings = _findings(upload)
    risks = (StoredIpRisk.query.filter_by(upload_id=upload.id)
             .order_by(StoredIpRisk.score.desc(), StoredIpRisk.ip).limit(15).all())
    incidents = build_incidents(findings)
    summary = upload.summary.get("attack_summary", [])

    base = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=base["BodyText"], fontSize=9.5, leading=13)
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=10, textColor=colors.HexColor("#555555"))
    mono = ParagraphStyle("mono", parent=body, fontName="Courier", fontSize=7, leading=8.5,
                          textColor=colors.HexColor("#333333"), leftIndent=8)
    h1 = ParagraphStyle("h1", parent=base["Heading1"], fontSize=20, spaceAfter=4)
    h2 = ParagraphStyle("h2", parent=base["Heading2"], fontSize=13, spaceBefore=12, spaceAfter=4)
    h3 = ParagraphStyle("h3", parent=base["Heading3"], fontSize=10.5, spaceBefore=8, spaceAfter=2)
    level_color = {"High": "#b3261e", "Medium": "#b26a00", "Low": "#2e7d32"}

    story = []
    story.append(Paragraph("LogSentinel security report", h1))
    story.append(Paragraph(f"File: <b>{pdf_text(upload.original_name, 120)}</b>", body))
    story.append(Paragraph(f"SHA-256: {pdf_text(upload.sha256)}", small))
    story.append(Paragraph(
        f"Log period: {pdf_text((upload.period_start or '-')[:19].replace('T', ' '))} to "
        f"{pdf_text((upload.period_end or '-')[:19].replace('T', ' '))} &nbsp;|&nbsp; "
        f"Report created: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M')} UTC", small))
    story.append(Spacer(1, 8))

    real = [f for f in findings if f.status != "false_positive"]
    dismissed = len(findings) - len(real)
    confirmed = sum(1 for f in findings if f.status == "confirmed")
    cells = [["Log lines", "Unique IPs", "High-risk IPs", "Medium-risk IPs", "Findings"],
             [f"{upload.total_entries:,}", str(upload.unique_ips), str(upload.high_count),
              str(upload.medium_count), str(len(real))]]
    table = Table(cells, colWidths=[34 * mm] * 5)
    table.setStyle(TableStyle([
        ("FONTSIZE", (0, 0), (-1, 0), 8), ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#555555")),
        ("FONTSIZE", (0, 1), (-1, 1), 15), ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"), ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cccccc")),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#dddddd")),
        ("TOPPADDING", (0, 1), (-1, 1), 6), ("BOTTOMPADDING", (0, 1), (-1, 1), 6),
    ]))
    story.append(table)
    story.append(Paragraph(
        f"Review status: {confirmed} confirmed, {dismissed} marked as false positive "
        f"(left out of this report's finding list), {len(real) - confirmed} not yet reviewed.", small))

    if summary:
        story.append(Paragraph("Attack types seen", h2))
        story.append(_bar_chart([(a["name"], a["hits"]) for a in summary], 480,
                                max(70, 22 * len(summary)), colors.HexColor("#b3261e")))
        story.append(Paragraph("Bars show the number of matching requests.", small))

    if risks:
        story.append(Paragraph("Riskiest IP addresses", h2))
        rows = [["IP address", "Risk", "Score", "Requests"]]
        for r in risks:
            rows.append([pdf_text(r.ip), r.level, str(r.score), f"{r.request_count:,}"])
        t = Table(rows, colWidths=[60 * mm, 30 * mm, 25 * mm, 35 * mm], repeatRows=1)
        style = [("FONTSIZE", (0, 0), (-1, -1), 9), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")),
                 ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cccccc"))]
        for i, r in enumerate(risks, start=1):
            style.append(("TEXTCOLOR", (1, i), (1, i), colors.HexColor(level_color.get(r.level, "#000000"))))
        t.setStyle(TableStyle(style))
        story.append(t)

    live = [i for i in incidents if i["level"] != "Dismissed"]
    if live:
        story.append(Paragraph("Incidents (what each IP did, in order)", h2))
        for inc in live[:12]:
            tag = " - MULTI-STAGE" if inc["multi_stage"] else ""
            story.append(KeepTogether([
                Paragraph(f"<b>{pdf_text(inc['ip'])}</b> &nbsp; {inc['level']} ({inc['score']}){tag}", body),
                Paragraph(pdf_text(inc["story"]), small),
                Spacer(1, 4)]))
            if inc["possible_compromise"]:
                story.append(Paragraph("<b>Check first:</b> a login may have succeeded after failed attempts.", small))

    if real:
        story.append(Paragraph("Findings and how to fix them", h2))
        seen_advice = set()
        for f in real[:40]:
            color = level_color.get(f.severity, "#000000")
            block = [Paragraph(
                f'<font color="{color}"><b>{f.severity}</b></font> &nbsp; <b>{pdf_text(f.name, 90)}</b> '
                f'from {pdf_text(f.ip)} &nbsp;({f.count} requests)', h3),
                Paragraph(f"{pdf_text((f.first_seen or '')[:19].replace('T', ' '))} to "
                          f"{pdf_text((f.last_seen or '')[:19].replace('T', ' '))}"
                          + (f" | MITRE ATT&amp;CK {pdf_text(f.mitre_id)}" if f.mitre_id else "")
                          + (f" | {f.status.replace('_', ' ')}" if f.status != "open" else ""), small)]
            if f.review_note:
                block.append(Paragraph(f"Reviewer note: {pdf_text(f.review_note, 300)}", small))
            for line in f.evidence[:2]:
                block.append(Paragraph(pdf_text(line, 230), mono))
            if f.rule_key not in seen_advice:
                seen_advice.add(f.rule_key)
                advice = get_remediation(f.rule_key)
                block.append(Paragraph(f"<b>What to do:</b> {pdf_text(advice['why'])}", body))
                for fix in advice["fixes"][:4]:
                    block.append(Paragraph("&bull; " + pdf_text(fix), body))
            else:
                block.append(Paragraph("Fixes: see the first finding of this type above.", small))
            story.append(KeepTogether(block))
        if len(real) > 40:
            story.append(Paragraph(f"{len(real) - 40} more findings are in the CSV export.", small))
    else:
        story.append(Paragraph("No suspicious activity was found by the current rules.", body))

    story.append(Paragraph("About this report", h2))
    story.append(Paragraph(
        "LogSentinel reads web-server access logs. It cannot see request bodies, so attacks "
        "hidden in POST data are not visible. Rules catch known patterns, so a disguised attack "
        "may be missed and normal traffic can occasionally look suspicious. An IP address "
        "identifies a network source, not a person. A risk score helps prioritise review; it is "
        "not proof of wrongdoing.", small))

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#777777"))
        canvas.drawString(18 * mm, 10 * mm, "LogSentinel report - " + upload.sha256[:16] + "...")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=18 * mm,
                            title="LogSentinel report", author="LogSentinel")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    name = f"logsentinel-report-{upload.id}.pdf"
    return Response(buffer.getvalue(), mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})
