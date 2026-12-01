"""Automated PDF Assessment Report Generator for Web VAPT Framework.

Generates professional, styled PDF vulnerability assessment reports using ReportLab,
complete with executive summary, risk metric cards, finding details, and remediation guidance.
"""

from __future__ import annotations

import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from config import config
from core.scan_plan import CORE_MODULES
from core.owasp import OWASP_2025_CATEGORIES, OWASP_COVERAGE, OWASP_VERSION
from core.owasp import map_finding_to_owasp
from core.redaction import redact_sensitive_data
from core.remediation import get_remediation_entry
from modules.common import get_logger
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen.canvas import Canvas
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    Paragraph,
    PageBreak,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

logger = get_logger("report_generator")
IST = timezone(timedelta(hours=5, minutes=30), name="IST")

# Color Palette
CYAN_PRIMARY = colors.HexColor("#00bcd4")
DARK_BG = colors.HexColor("#0f172a")
DARK_CARD = colors.HexColor("#1e293b")
TEXT_LIGHT = colors.HexColor("#f8fafc")
TEXT_MUTED = colors.HexColor("#94a3b8")
SEVERITY_COLORS = {
    "CRITICAL": colors.HexColor("#ef4444"),
    "HIGH": colors.HexColor("#f97316"),
    "MEDIUM": colors.HexColor("#eab308"),
    "LOW": colors.HexColor("#10b981"),
    "INFO": colors.HexColor("#3b82f6"),
}
REMEDIATION_REFERENCE_LABELS = {
    "HTTP_Headers_Cheat_Sheet.html": "OWASP HTTP Security Response Headers Cheat Sheet",
    "Content_Security_Policy_Cheat_Sheet.html": "OWASP Content Security Policy Cheat Sheet",
    "Clickjacking_Defense_Cheat_Sheet.html": "OWASP Clickjacking Defense Cheat Sheet",
    "Transport_Layer_Security_Cheat_Sheet.html": "OWASP Transport Layer Security Cheat Sheet",
    "HTTP_Strict_Transport_Security_Cheat_Sheet.html": "OWASP HTTP Strict Transport Security Cheat Sheet",
    "Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html": "OWASP Cross-Site Request Forgery Prevention Cheat Sheet",
    "Authorization_Cheat_Sheet.html": "OWASP Authorization Cheat Sheet",
    "SQL_Injection_Prevention_Cheat_Sheet.html": "OWASP SQL Injection Prevention Cheat Sheet",
    "Cross_Site_Scripting_Prevention_Cheat_Sheet.html": "OWASP Cross Site Scripting Prevention Cheat Sheet",
    "Logging_Cheat_Sheet.html": "OWASP Logging Cheat Sheet",
}


def _get_severity_color(severity: str) -> colors.HexColor:
    return SEVERITY_COLORS.get(severity.upper(), colors.HexColor("#64748b"))


def _escape_xml(text: Any) -> str:
    """Safely escape text for ReportLab Paragraph XML parsing."""
    if text is None:
        return ""
    s = str(text)
    s = s.replace("&", "&amp;")
    s = s.replace("<", "&lt;").replace(">", "&gt;")
    s = s.replace('"', "&quot;").replace("'", "&apos;")
    return s


def _local_datetime(value: Any) -> str:
    if not value:
        return "Not recorded"
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=IST)
        return parsed.astimezone(IST).strftime("%d-%m-%Y %I:%M %p IST")
    except (TypeError, ValueError):
        return str(value)


def _report_identity(assessment: Dict[str, Any]) -> tuple[str, str]:
    options = assessment.get("options") if isinstance(assessment.get("options"), dict) else {}
    engagement = options.get("engagement_profile")
    engagement = engagement if isinstance(engagement, dict) else {}
    author = (
        engagement.get("report_author")
        or options.get("report_author")
        or assessment.get("report_author")
        or config.REPORT_AUTHOR
        or "Logeshwaran"
    )
    organization = (
        engagement.get("report_organization")
        or options.get("report_organization")
        or assessment.get("report_organization")
        or config.REPORT_ORGANIZATION
        or ""
    )
    return str(author).strip() or "Logeshwaran", str(organization).strip()


def _as_display_list(value: Any) -> str:
    if isinstance(value, str):
        entries = [item.strip() for item in value.replace(",", "\n").splitlines() if item.strip()]
    elif isinstance(value, (list, tuple, set)):
        entries = [str(item).strip() for item in value if str(item).strip()]
    else:
        entries = []
    return ", ".join(entries) if entries else "Not provided by operator"


def _finding_assessment_label(finding: Dict[str, Any]) -> str:
    severity = str(finding.get("severity", "INFO")).upper()
    finding_type = str(finding.get("classification") or finding.get("finding_type") or "").upper()
    status = str(finding.get("verification_status") or finding.get("status") or "").upper()
    confidence = str(finding.get("confidence_level") or "").strip().lower()
    if severity == "INFO" or finding_type in {"OBSERVATION", "INFORMATIONAL"}:
        return "Informational"
    if status in {"POTENTIAL", "INCONCLUSIVE", "UNVERIFIED", "ERROR"} or confidence == "likely":
        return "Likely"
    if status == "CONFIRMED" and finding.get("validated", True):
        return "Confirmed"
    return "Likely"


class _NumberedCanvas(Canvas):
    def __init__(self, *args: Any, assessment_id: str, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.assessment_id = assessment_id
        self.report_author = config.REPORT_AUTHOR or "Logeshwaran"
        self.report_organization = config.REPORT_ORGANIZATION or ""
        self._saved_page_states: List[Dict[str, Any]] = []
        self.setAuthor(self.report_author)
        self.setTitle("Web VAPT Security Assessment Report")
        self.setCreator("Web VAPT Framework")

    def showPage(self) -> None:
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        page_total = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_running_header_footer(page_total)
            super().showPage()
        super().save()

    def _draw_running_header_footer(self, page_total: int) -> None:
        width, height = self._pagesize
        self.saveState()
        self.setStrokeColor(colors.HexColor("#cbd5e1"))
        self.line(36, height - 28, width - 36, height - 28)
        self.setFont("Helvetica", 7)
        self.setFillColor(colors.HexColor("#475569"))
        self.drawString(36, height - 22, "Web VAPT Framework | Security Assessment")
        self.drawRightString(width - 36, height - 22, f"Assessment ID: {self.assessment_id}")
        self.line(36, 28, width - 36, 28)
        self.drawString(
            36,
            16,
            f"Prepared by {self.report_author} | Confidential | Page {self._pageNumber} of {page_total}",
        )
        self.restoreState()


def _create_numbered_canvas(
    *args: Any,
    assessment_id: str,
    author: str,
    organization: str,
    **kwargs: Any,
) -> _NumberedCanvas:
    canvas = _NumberedCanvas(*args, assessment_id=assessment_id, **kwargs)
    canvas.report_author = author
    canvas.report_organization = organization
    canvas.setAuthor(author)
    if organization:
        canvas.setSubject(f"Organization: {organization}")
    return canvas


def generate_pdf_report(
    assessment: Dict[str, Any],
    findings: List[Dict[str, Any]],
    modules: Optional[List[Dict[str, Any]]] = None,
    output_path: Optional[Path] = None,
    attack_surface: Optional[Dict[str, Any]] = None,
) -> str:
    """Generate a comprehensive, executive-ready PDF report for an assessment.

    Args:
        assessment: Assessment dictionary record
        findings: List of finding dictionaries
        modules: List of module execution log dictionaries
        output_path: Optional custom destination path
        attack_surface: Optional external attack surface snapshot

    Returns:
        Absolute string path to generated PDF file
    """
    config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    scan_id = assessment.get("id", "unknown")
    short_id = str(scan_id)[:8]
    options = assessment.get("options") if isinstance(assessment.get("options"), dict) else {}
    engagement = options.get("engagement_profile") if isinstance(options.get("engagement_profile"), dict) else {}
    report_author, report_organization = _report_identity(assessment)
    authenticated_scan = bool(options.get("authenticated_scan"))
    auth_id = engagement.get("authorization_reference") or assessment.get("authorization_id") or "Not recorded"
    scan_profile = assessment.get("scan_profile") or options.get("scan_profile") or "STANDARD"
    in_scope_domains = engagement.get("in_scope_domains") or options.get("in_scope_domains") or assessment.get("in_scope_domains")
    in_scope_ips = engagement.get("in_scope_ips") or options.get("in_scope_ips") or assessment.get("in_scope_ips")
    out_of_scope = engagement.get("out_of_scope") or options.get("out_of_scope") or assessment.get("out_of_scope")
    window_start = engagement.get("window_start") or options.get("window_start") or assessment.get("window_start")
    window_end = engagement.get("window_end") or options.get("window_end") or assessment.get("window_end")
    scope_recorded = bool(_as_display_list(in_scope_domains) != "Not provided by operator"
                          or _as_display_list(in_scope_ips) != "Not provided by operator")
    testing_window = (
        f"{window_start or 'Not provided by operator'} to "
        f"{window_end or 'Not provided by operator'}"
        if window_start or window_end
        else "Not provided by operator"
    )

    if output_path:
        target_file = Path(output_path)
    else:
        target_file = config.REPORTS_DIR / f"VAPT_Report_{short_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"

    doc = SimpleDocTemplate(
        str(target_file),
        pagesize=letter,
        leftMargin=36,
        rightMargin=36,
        topMargin=50,
        bottomMargin=42,
    )
    doc.author = report_author
    doc.title = "Web VAPT Security Assessment Report"
    doc.creator = "Web VAPT Framework"
    doc.subject = f"Organization: {report_organization}" if report_organization else ""

    styles = getSampleStyleSheet()

    # Custom Styles
    style_title = ParagraphStyle(
        "ReportTitle",
        parent=styles["Heading1"],
        fontName="Helvetica-Bold",
        fontSize=20,
        leading=24,
        textColor=colors.HexColor("#0f172a"),
        alignment=0,
    )
    style_subtitle = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#64748b"),
    )
    style_heading = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=13,
        leading=17,
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=12,
        spaceAfter=6,
    )
    style_body = ParagraphStyle(
        "ReportBody",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#334155"),
    )
    style_body_bold = ParagraphStyle(
        "ReportBodyBold",
        parent=style_body,
        fontName="Helvetica-Bold",
    )
    style_table_cell = ParagraphStyle(
        "FindingsTableCell",
        parent=style_body,
        fontSize=7,
        leading=9,
        splitLongWords=0,
    )
    style_severity_cell = ParagraphStyle(
        "FindingsSeverityCell",
        parent=style_table_cell,
        fontName="Helvetica-Bold",
        alignment=1,
        splitLongWords=0,
    )
    style_evidence = ParagraphStyle(
        "EvidenceBox",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#1e293b"),
    )

    story = []

    # 1. Header Banner
    story.append(Paragraph(config.PROJECT_NAME.upper(), style_subtitle))
    story.append(Paragraph("Security Vulnerability Assessment Report", style_title))
    story.append(
        Paragraph(
            "Automated Defensive Security Audit & Penetration Testing Assessment &bull; Evidence-Based",
            style_subtitle,
        )
    )
    story.append(Spacer(1, 10))
    story.append(HRFlowable(width="100%", thickness=2, color=CYAN_PRIMARY, spaceAfter=15))
    story.append(Paragraph("<b>CONFIDENTIAL - AUTHORIZED ASSESSMENT REPORT</b>", style_heading))
    story.append(Paragraph(f"<b>Target:</b> {_escape_xml(redact_sensitive_data(assessment.get('normalized_url') or assessment.get('target', 'N/A')))}", style_body))
    story.append(Paragraph(f"<b>Assessment ID:</b> {_escape_xml(str(scan_id))}", style_body))
    story.append(Paragraph(f"<b>Prepared by:</b> {_escape_xml(report_author)}", style_body))
    if report_organization:
        story.append(Paragraph(f"<b>Organization:</b> {_escape_xml(report_organization)}", style_body))
    story.append(Paragraph(f"<b>Scan profile:</b> {_escape_xml(str(scan_profile))}", style_body))
    story.append(Paragraph(f"<b>Authorization reference:</b> {_escape_xml(str(auth_id))}", style_body))
    story.append(Paragraph(
        f"<b>Assessment window:</b> {_escape_xml(_local_datetime(assessment.get('start_time')))} "
        f"to {_escape_xml(_local_datetime(assessment.get('end_time')))}",
        style_body,
    ))
    story.append(Paragraph(
        f"<b>Authorization scope:</b> In-scope domains: {_escape_xml(_as_display_list(in_scope_domains))}; "
        f"in-scope IPs: {_escape_xml(_as_display_list(in_scope_ips))}; "
        f"out-of-scope: {_escape_xml(_as_display_list(out_of_scope))}; "
        f"testing window: {_escape_xml(testing_window)}",
        style_body,
    ))
    if not scope_recorded:
        story.append(Paragraph(
            "<font color='#b91c1c'><b>Authorization scope not recorded</b></font>",
            style_body_bold,
        ))
    if engagement.get("type") == "Bug bounty":
        story.append(Paragraph(
            "Missing security headers and informational findings are often out of scope or ineligible for rewards. "
            "Read the program policy before submitting.",
            style_body,
        ))
    story.append(Paragraph(
        f"<b>Generated (local time):</b> {_escape_xml(datetime.now(IST).strftime('%d-%m-%Y %I:%M %p IST'))}",
        style_body,
    ))
    story.append(PageBreak())

    # 2. Executive Assessment Overview Table
    # Only surface real database values. Non-terminal or missing metrics render as "—"
    # instead of fabricating 100/100, 100% coverage, HIGH confidence, or COMPLETE.
    risk_level = (assessment.get("risk_level") or "N/A").upper()
    sec_score = assessment.get("security_score")
    assessment_status_db = str(assessment.get("status", "")).upper()
    assessment_status = str(assessment.get("assessment_status", "")).upper()
    if assessment_status_db == "FAILED":
        sec_score = None
        risk_level = "N/A"

    cov_raw = assessment.get("assessment_coverage")
    if cov_raw is None or assessment_status_db not in ("COMPLETED",):
        coverage = None
    else:
        try:
            coverage = round(float(cov_raw), 1)
        except (ValueError, TypeError):
            coverage = None
    coverage_text = f"{coverage}%" if coverage is not None else "Not recorded"

    if coverage is not None:
        if coverage >= 90.0:
            conf = "HIGH"
            status = assessment_status or "COMPLETE"
            warning = None
        elif coverage >= 70.0:
            conf = "MEDIUM"
            status = assessment_status or "PARTIAL"
            warning = None
        else:
            conf = "LOW"
            status = assessment_status or "PARTIAL"
            warning = "PARTIAL ASSESSMENT — Security posture may not represent the complete target security state."
    else:
        conf = assessment.get("assessment_confidence") or "—"
        if assessment_status_db in ("PENDING", "RUNNING"):
            status = "IN PROGRESS"
        else:
            status = assessment_status_db or "IN PROGRESS"
        warning = None

    normalized_target = _escape_xml(redact_sensitive_data(
        assessment.get("normalized_url") or assessment.get("target", "N/A")
    ))
    module_names_completed = {
        str(module.get("module_name", ""))
        for module in (modules or [])
        if str(module.get("status", "")).upper().replace("_", " ") == "SUCCESS"
        and not module.get("errors")
    }
    all_core_modules_ran = all(name in module_names_completed for name in CORE_MODULES)
    try:
        numeric_score = float(sec_score) if sec_score is not None else None
    except (ValueError, TypeError):
        numeric_score = None
    score_unavailable = (
        assessment_status == "PARTIAL"
        or status == "PARTIAL"
        or coverage is None
        or coverage < 60.0
        or (
            numeric_score == 100.0
            and (coverage < 80.0 or not all_core_modules_ran)
        )
    )
    score_display = (
        f"Not scored: insufficient coverage ({coverage if coverage is not None else 'unknown'}%)"
        if score_unavailable
        else f"{sec_score if sec_score is not None else '—'} / 100"
    )
    posture_label = (
        f" ({_escape_xml(risk_level)})"
        if not score_unavailable and sec_score is not None and risk_level != "N/A"
        else ""
    )

    meta_table_data = [[
        Paragraph("<b>Assessment Status:</b>", style_body),
        Paragraph("<b>Assessment Coverage:</b>", style_body),
        Paragraph("<b>Assessment Confidence:</b>", style_body),
        Paragraph("<b>Security Posture Score:</b>", style_body),
    ], [
        Paragraph(_escape_xml(status), style_body_bold),
        Paragraph(_escape_xml(f"{coverage}%" if coverage is not None else "Not recorded"), style_body_bold),
        Paragraph(_escape_xml(conf), style_body_bold),
        Paragraph(
            f"<b>{_escape_xml(score_display)}</b>{posture_label}",
            style_body_bold,
        ),
    ]]

    has_warning_row = False
    if warning:
        has_warning_row = True
        meta_table_data.append([
            Paragraph("<b>Assessment Warning:</b>", style_body),
            Paragraph(f"<font color='#dc2626'><b>{_escape_xml(warning)}</b></font>", style_body),
            Paragraph("", style_body),
            Paragraph("", style_body),
        ])

    meta_table = Table(meta_table_data, colWidths=[1.4 * inch, 1.4 * inch, 1.4 * inch, 3.3 * inch])
    meta_table_style = [
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#cbd5e1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
    ]
    if has_warning_row:
        last_row = len(meta_table_data) - 1
        meta_table_style.extend([
            ("SPAN", (1, last_row), (3, last_row)),
            ("BACKGROUND", (0, last_row), (-1, last_row), colors.HexColor("#fef2f2")),
        ])
    meta_table.setStyle(TableStyle(meta_table_style))
    story.append(meta_table)
    if assessment.get("connectivity_failure_stage"):
        connectivity_failure = (
            f"<b>Connectivity failed at:</b> {_escape_xml(assessment['connectivity_failure_stage'])}"
        )
        if assessment.get("connectivity_error_type"):
            connectivity_failure += (
                f" &bull; <b>Error type:</b> {_escape_xml(assessment['connectivity_error_type'])}"
            )
        story.append(Paragraph(connectivity_failure, style_body))
        story.append(Spacer(1, 6))

    if warning:
        story.append(Spacer(1, 6))
        warning_banner_style = ParagraphStyle(
            "ExecutiveWarningBanner",
            parent=styles["Normal"],
            fontName="Helvetica-Bold",
            fontSize=9,
            leading=13,
            textColor=colors.HexColor("#991b1b"),
        )
        warning_banner = Table(
            [[Paragraph(f"<b>&#9888; WARNING:</b> {_escape_xml(warning)}", warning_banner_style)]],
            colWidths=[7.5 * inch],
        )
        warning_banner.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#fef2f2")),
                ("BOX", (0, 0), (-1, -1), 1.5, colors.HexColor("#ef4444")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ])
        )
        story.append(warning_banner)

    story.append(Spacer(1, 10))

    from core.risk_engine import calculate_risk_profile
    risk_data = calculate_risk_profile(findings)
    confirmed_findings = risk_data.get("in_scope_findings", [])
    inconclusive_findings = risk_data.get("inconclusive_findings", [])
    out_of_scope_findings = risk_data.get("out_of_scope_findings", [])
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    for finding_group in (confirmed_findings, inconclusive_findings, out_of_scope_findings):
        finding_group.sort(key=lambda finding: severity_order.get(str(finding.get("severity", "INFO")).upper(), 4))

    sec_idx = 1

    # 3. Severity Breakdown Summary
    crit_cnt = risk_data.get("critical_count", 0)
    high_cnt = risk_data.get("high_count", 0)
    med_cnt = risk_data.get("medium_count", 0)
    low_cnt = risk_data.get("low_count", 0)
    info_cnt = risk_data.get("info_count", 0)

    story.append(Paragraph(f"{sec_idx}. Executive Summary", style_heading))
    sec_idx += 1
    story.append(Paragraph(
        f"This first-pass assessment is <b>{_escape_xml(status)}</b>, with "
        f"<b>{_escape_xml(coverage_text)}</b> module coverage. "
        f"Automated modules recorded {crit_cnt} critical, {high_cnt} high, {med_cnt} medium, "
        f"{low_cnt} low, and {info_cnt} informational findings. This is not a completeness claim; "
        "manual review remains necessary for access control and business logic.",
        style_body,
    ))
    if score_unavailable:
        story.append(Paragraph(
            f"<b>Security posture score:</b> Not scored because coverage/status is insufficient "
            f"({coverage if coverage is not None else 'unknown'}%).",
            style_body,
        ))
    severity_chart = Drawing(450, 94)
    severity_values = [
        ("Critical", crit_cnt, SEVERITY_COLORS["CRITICAL"]),
        ("High", high_cnt, SEVERITY_COLORS["HIGH"]),
        ("Medium", med_cnt, SEVERITY_COLORS["MEDIUM"]),
        ("Low", low_cnt, SEVERITY_COLORS["LOW"]),
        ("Informational", info_cnt, SEVERITY_COLORS["INFO"]),
    ]
    max_count = max((value for _, value, _ in severity_values), default=0) or 1
    for row_index, (label, value, color) in enumerate(severity_values):
        y = 76 - row_index * 17
        severity_chart.add(String(0, y, label, fontName="Helvetica", fontSize=8, fillColor=DARK_BG))
        severity_chart.add(Rect(85, y - 2, 300 * value / max_count, 10, fillColor=color, strokeColor=None))
        severity_chart.add(String(395, y, str(value), fontName="Helvetica-Bold", fontSize=8, fillColor=DARK_BG))
    story.append(severity_chart)
    story.append(Paragraph(
        "<b>Key takeaways</b><br/>"
        "&bull; Results describe only the modules that completed for this target and time window.<br/>"
        "&bull; A clean or informational-only result does not establish that the application is secure.<br/>"
        "&bull; Manually test authorization boundaries, authenticated workflows, and business logic.",
        style_body,
    ))
    story.append(Spacer(1, 8))
    story.append(Paragraph(f"{sec_idx}. Scope and Methodology", style_heading))
    sec_idx += 1

    module_names_used = sorted({
        str(module.get("module_name"))
        for module in (modules or [])
        if str(module.get("status", "")).upper().replace("_", " ") not in ("NOT RUN", "SKIPPED")
    })
    story.append(Paragraph(
        f"<b>In-scope domains:</b> {_escape_xml(_as_display_list(in_scope_domains))}<br/>"
        f"<b>In-scope IPs:</b> {_escape_xml(_as_display_list(in_scope_ips))}<br/>"
        f"<b>Out-of-scope:</b> {_escape_xml(_as_display_list(out_of_scope))}<br/>"
        f"<b>Testing window:</b> {_escape_xml(testing_window)}<br/>"
        f"<b>Profile:</b> {_escape_xml(str(scan_profile))}<br/>"
        f"<b>Standards:</b> OWASP Top 10:{OWASP_VERSION}; OWASP WSTG v4.2<br/>"
        "<b>Method:</b> Passive or low-impact, read-only checks; no exploit payloads or destructive testing.<br/>"
        f"<b>Authenticated checks:</b> {'Enabled; explicit written permission covering the test account is required.' if authenticated_scan else 'Not enabled; all modules used unauthenticated requests.'}<br/>"
        f"<b>Modules recorded:</b> {_escape_xml(_as_display_list(module_names_used))}",
        style_body,
    ))
    story.append(Spacer(1, 8))
    story.append(Paragraph(f"{sec_idx}. Severity Summary and Coverage", style_heading))
    sec_idx += 1
    breakdown_data = [
        ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "IN-SCOPE FINDINGS", "COVERAGE"],
        [
            str(crit_cnt),
            str(high_cnt),
            str(med_cnt),
            str(low_cnt),
            str(info_cnt),
            str(len(confirmed_findings)),
            coverage_text,
        ],
    ]
    breakdown_table = Table(breakdown_data, colWidths=[0.9 * inch, 0.9 * inch, 0.95 * inch, 0.85 * inch, 0.85 * inch, 1.55 * inch, 1.5 * inch])
    breakdown_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (0, 0), SEVERITY_COLORS["CRITICAL"]),
            ("BACKGROUND", (1, 0), (1, 0), SEVERITY_COLORS["HIGH"]),
            ("BACKGROUND", (2, 0), (2, 0), SEVERITY_COLORS["MEDIUM"]),
            ("BACKGROUND", (3, 0), (3, 0), SEVERITY_COLORS["LOW"]),
            ("BACKGROUND", (4, 0), (4, 0), SEVERITY_COLORS["INFO"]),
            ("BACKGROUND", (5, 0), (5, 0), colors.HexColor("#0284c7")),
            ("BACKGROUND", (6, 0), (6, 0), colors.HexColor("#0f766e")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, 0), 7.5),
            ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#f1f5f9")),
            ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 1), (-1, 1), 11),
            ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#cbd5e1")),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ])
    )
    story.append(breakdown_table)
    story.append(Spacer(1, 12))

    # Optional: External Attack Surface Overview Table (using the exact same snapshot)
    if attack_surface:
        story.append(Paragraph(f"{sec_idx}. External Attack Surface &amp; Asset Topology", style_heading))
        sec_idx += 1

        sub_cnt = len(attack_surface.get("subdomains", []))
        ip_cnt = len(attack_surface.get("ip_addresses", []))
        port_cnt = len(attack_surface.get("open_ports", []))
        total_n = attack_surface.get("total_nodes", 0)

        port_st = attack_surface.get("port_scan_status", "SUCCESS")
        sub_st = attack_surface.get("subdomain_status", "SUCCESS")

        port_str = f"{port_cnt} Ports" if port_st != "FAILED" else "No verified data"
        sub_ip_str = f"{sub_cnt} Sub / {ip_cnt} IP" if (sub_st != "FAILED" or sub_cnt > 0 or ip_cnt > 0) else "No verified data"

        surface_data = [
            ["TARGET ROOT", "SUBDOMAINS & IPS", "OPEN PORTS & SERVICES", "TOTAL SURFACE NODES"],
            [
                _escape_xml(str(attack_surface.get("target", normalized_target))),
                sub_ip_str,
                port_str,
                str(total_n),
            ],
        ]
        surface_table = Table(surface_data, colWidths=[2.2 * inch, 1.8 * inch, 1.8 * inch, 1.7 * inch])
        surface_table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 8),
                ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#f8fafc")),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 1), (-1, 1), 10),
                ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#cbd5e1")),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ])
        )
        story.append(surface_table)
        story.append(Spacer(1, 12))

    report_findings = confirmed_findings + inconclusive_findings + out_of_scope_findings
    finding_report_ids = {
        id(finding): f"VAPT-{index:03d}"
        for index, finding in enumerate(report_findings, 1)
    }

    def _render_finding_card(report_id: str, finding: Dict[str, Any]) -> Table:
        sev = str(finding.get("severity", "INFO")).upper()
        sev_color = _get_severity_color(sev)
        assessment_label = _finding_assessment_label(finding)
        finding_type = str(finding.get("classification") or finding.get("finding_type") or "INFORMATIONAL")

        card_elements = []
        title_clean = _escape_xml(finding.get("title", "Untitled Finding"))
        kev_badge = " &bull; <font color='#dc2626'><b>[CISA KEV]</b></font>" if finding.get("cisa_kev") else ""
        header_text = (
            f"<b>{report_id}: {title_clean}</b> &nbsp;&nbsp; "
            f"<font color='{sev_color.hexval()}'><b>[{sev}]</b></font> &bull; "
            f"<i>{assessment_label}</i>{kev_badge}"
        )
        card_elements.append(Paragraph(header_text, style_body_bold))
        card_elements.append(Spacer(1, 4))

        desc_clean = _escape_xml(finding.get("description", ""))
        card_elements.append(Paragraph(f"<b>Description:</b> {desc_clean}", style_body))
        card_elements.append(Spacer(1, 3))

        evidence = finding.get("evidence")
        if evidence:
            card_elements.append(Paragraph("<b>Technical Evidence:</b>", style_body_bold))
            evidence_clean = _escape_xml(redact_sensitive_data(evidence))
            card_elements.append(Paragraph(evidence_clean, style_evidence))
            card_elements.append(Spacer(1, 3))

        checked_url = finding.get("url_checked") or finding.get("target")
        title_lower = str(finding.get("title", "")).lower()
        is_tls_finding = any(
            token in title_lower
            for token in ("tls", "ssl", "certificate", "unencrypted http", "plaintext http")
        )
        if is_tls_finding:
            endpoint_match = re.search(r"(?:TLS endpoint:\s*)?([A-Za-z0-9.-]+:\d{1,5})", str(finding.get("evidence", "")))
            if endpoint_match:
                checked_url = endpoint_match.group(1)
        if checked_url:
            checked_label = "Host and port checked" if is_tls_finding else "URL checked"
            card_elements.append(Paragraph(f"<b>{checked_label}:</b> {_escape_xml(redact_sensitive_data(checked_url))}", style_body))
            card_elements.append(Spacer(1, 3))

        if finding.get("impact"):
            card_elements.append(Paragraph(f"<b>Impact:</b> {_escape_xml(finding.get('impact'))}", style_body))
            card_elements.append(Spacer(1, 3))

        if finding.get("security_control"):
            card_elements.append(Paragraph(f"<b>Defensive Control:</b> {_escape_xml(finding['security_control'])}", style_body))
            card_elements.append(Spacer(1, 3))

        recom_clean = _escape_xml(finding.get("recommendation", ""))
        card_elements.append(
            Paragraph(
                f"<b>Remediation Recommendation:</b> <font color='#059669'>{recom_clean}</font>",
                style_body,
            )
        )
        card_elements.append(Spacer(1, 4))
        verification_target = checked_url or assessment.get("normalized_url") or assessment.get("target")
        remediation = get_remediation_entry(
            finding_type,
            title=str(finding.get("title", "")),
            target=verification_target,
        )
        provided_remediation = finding.get("remediation_details")
        if (
            isinstance(provided_remediation, dict)
            and provided_remediation.get("remediation_key") == remediation.get("remediation_key")
        ):
            remediation.update(provided_remediation)
        card_elements.append(Paragraph(
            f"<b>Fix:</b> {_escape_xml(remediation.get('fix') or remediation.get('explanation', 'Manual review required.'))}",
            style_body,
        ))
        steps = remediation.get("steps") or []
        if steps:
            card_elements.append(Paragraph(
                "<b>Fix steps:</b><br/>" + "<br/>".join(
                    f"{index}. {_escape_xml(step)}" for index, step in enumerate(steps, 1)
                ),
                style_body,
            ))
        for example_label, example_key in (
            ("nginx", "nginx_example"),
            ("Apache", "apache_example"),
            ("Flask", "framework_example"),
        ):
            card_elements.append(Paragraph(
                f"<b>{example_label} example:</b> {_escape_xml(remediation.get(example_key) or 'Not provided by operator')}",
                style_body,
            ))

        curl_command = remediation.get("verification_command") or "Not provided by operator"
        card_elements.append(Paragraph(
            f"<b>How to verify:</b> {_escape_xml(remediation.get('verification') or 'Repeat a safe read-only check.')}",
            style_body,
        ))
        card_elements.append(Paragraph(
            f"<b>Command:</b> {_escape_xml(curl_command)}",
            style_evidence,
        ))
        references = remediation.get("references") or []
        if references:
            reference_markup = []
            for reference in references:
                reference = str(reference)
                label = REMEDIATION_REFERENCE_LABELS.get(
                    reference.rsplit("/", 1)[-1],
                    "OWASP Cheat Sheet reference",
                )
                if reference.startswith("https://cheatsheetseries.owasp.org/cheatsheets/"):
                    reference_markup.append(
                        f'<link href="{_escape_xml(reference)}" color="#0f766e">{_escape_xml(label)}</link>'
                    )
                elif reference == "https://www.rfc-editor.org/rfc/rfc9116":
                    reference_markup.append(
                        f'<link href="{_escape_xml(reference)}" color="#0f766e">RFC 9116</link>'
                    )
                elif reference.startswith("https://developer.mozilla.org/"):
                    reference_markup.append(
                        f'<link href="{_escape_xml(reference)}" color="#0f766e">MDN {reference.rsplit("/", 1)[-1]}</link>'
                    )
                else:
                    reference_markup.append(_escape_xml(label))
            card_elements.append(Paragraph(
                "<b>References:</b> " + "; ".join(reference_markup),
                style_subtitle,
            ))
        card_elements.append(Spacer(1, 4))

        meta_items = []
        mapped_id, mapped_name = map_finding_to_owasp(
            f"{finding.get('category', '')} {finding.get('title', '')}"
        )
        meta_items.append(
            f"<b>OWASP Top 10:{OWASP_VERSION}:</b> "
            f"{_escape_xml(f'{mapped_id}:{OWASP_VERSION} {mapped_name}')}"
        )
        if finding.get("wstg_id"):
            meta_items.append(f"<b>WSTG:</b> {_escape_xml(finding['wstg_id'])}")
        if finding.get("cve"):
            meta_items.append(f"<b>CVE:</b> {_escape_xml(finding['cve'])}")
        if finding.get("cwe"):
            meta_items.append(f"<b>CWE:</b> {_escape_xml(finding['cwe'])}")
        if finding.get("cvss") is not None:
            meta_items.append(f"<b>CVSS (estimated):</b> {_escape_xml(finding['cvss'])}")
        else:
            meta_items.append("<b>CVSS:</b> Not scored")
        if finding.get("epss_percentile") is not None:
            meta_items.append(f"<b>EPSS:</b> {float(finding['epss_percentile'])*100:.1f}%")
        if finding.get("false_positive_notes"):
            card_elements.append(Paragraph(
                f"<b>False-positive notes:</b> {_escape_xml(finding['false_positive_notes'])}",
                style_subtitle,
            ))

        if meta_items:
            card_elements.append(Paragraph(" &nbsp;|&nbsp; ".join(meta_items), style_subtitle))

        card_table = Table([[card_elements]], colWidths=[7.5 * inch])
        card_table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (0, 0), colors.HexColor("#f8fafc")),
                ("BOX", (0, 0), (0, 0), 1, colors.HexColor("#cbd5e1")),
                ("LINELEFT", (0, 0), (0, 0), 3, sev_color),
                ("TOPPADDING", (0, 0), (0, 0), 7),
                ("BOTTOMPADDING", (0, 0), (0, 0), 7),
                ("LEFTPADDING", (0, 0), (0, 0), 9),
                ("RIGHTPADDING", (0, 0), (0, 0), 9),
            ])
        )
        return card_table

    # 4. Confirmed In-Scope Findings
    story.append(Paragraph(f"{sec_idx}. Findings and Observations ({len(confirmed_findings) + len(inconclusive_findings)})", style_heading))
    sec_idx += 1
    story.append(Paragraph(
        "CVSS values are estimates for prioritization and have not been independently validated for this application's context.",
        style_subtitle,
    ))
    summary_rows = [[
        Paragraph("<b>ID</b>", style_table_cell),
        Paragraph("<b>Title</b>", style_table_cell),
        Paragraph("<b>Severity</b>", style_table_cell),
        Paragraph("<b>OWASP Top 10:2025</b>", style_table_cell),
        Paragraph("<b>Assessment</b>", style_table_cell),
    ]]
    for finding in report_findings:
        mapped_id, mapped_name = map_finding_to_owasp(
            f"{finding.get('category', '')} {finding.get('title', '')}"
        )
        summary_rows.append([
            Paragraph(finding_report_ids[id(finding)], style_table_cell),
            Paragraph(_escape_xml(finding.get("title", "Untitled")), style_table_cell),
            Paragraph(_escape_xml(str(finding.get("severity", "INFO"))), style_severity_cell),
            Paragraph(_escape_xml(f"{mapped_id}:{OWASP_VERSION} {mapped_name}"), style_table_cell),
            Paragraph(_escape_xml(_finding_assessment_label(finding)), style_table_cell),
        ])
    findings_summary = Table(
        summary_rows,
        colWidths=[0.85 * inch, 2.1 * inch, 0.75 * inch, 2.55 * inch, 1.25 * inch],
        repeatRows=1,
    )
    findings_summary.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor("#cbd5e1")),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(findings_summary)
    story.append(Spacer(1, 8))
    if confirmed_findings:
        for finding in confirmed_findings:
            story.append(KeepTogether([
                _render_finding_card(finding_report_ids[id(finding)], finding),
                Spacer(1, 8),
            ]))
    elif not inconclusive_findings:
        story.append(
            Paragraph(
                "<i>None identified in the modules that ran.</i>",
                style_body,
            )
        )
        story.append(Spacer(1, 10))

    # 5. Inconclusive & Potential Findings
    if inconclusive_findings:
        story.append(Spacer(1, 8))
        story.append(Paragraph(f"{sec_idx}. Potential &amp; Inconclusive Observations ({len(inconclusive_findings)})", style_heading))
        sec_idx += 1
        for finding in inconclusive_findings:
            story.append(KeepTogether([
                _render_finding_card(finding_report_ids[id(finding)], finding),
                Spacer(1, 8),
            ]))

    # 6. Out-of-Scope Findings
    if out_of_scope_findings:
        story.append(Spacer(1, 8))
        story.append(Paragraph(f"{sec_idx}. Out-of-Scope &amp; External Infrastructure Observations ({len(out_of_scope_findings)})", style_heading))
        sec_idx += 1
        for finding in out_of_scope_findings:
            story.append(KeepTogether([
                _render_finding_card(finding_report_ids[id(finding)], finding),
                Spacer(1, 8),
            ]))

    # 7. Assessment Limitations & Module Errors
    story.append(Spacer(1, 10))
    story.append(Paragraph(f"{sec_idx}. Assessment Methodology, Pipeline Execution &amp; Limitations", style_heading))
    sec_idx += 1
    methodology_desc = (
        f"<b>Testing Methodology &amp; Taxonomy Standards:</b> This first-pass assessment uses the OWASP Top 10:{OWASP_VERSION} taxonomy "
        "and OWASP Web Security Testing Guide (WSTG v4.2) as references. "
        "All vulnerability evaluations strictly adhere to non-destructive verification protocols. "
        "Observations represent point-in-time configuration analysis and do not guarantee detection of all business logic or zero-day vulnerabilities."
    )
    story.append(Paragraph(methodology_desc, style_body))
    story.append(Spacer(1, 6))
    story.append(Paragraph("<b>What was NOT tested</b>", style_body_bold))
    story.append(Paragraph(
        "No exploit payloads, brute force, denial-of-service, state-changing requests, or access-control/business-logic "
        "verification were performed. Automated checks do not replace manual review of authenticated workflows, "
        "tenant boundaries, source code, or application-specific design.",
        style_body,
    ))
    story.append(Spacer(1, 8))
    coverage_rows = [["OWASP Top 10:2025 category", "Coverage", "Modules involved", "Not checked"]]
    for category_id, category_name in OWASP_2025_CATEGORIES.items():
        category_coverage = OWASP_COVERAGE[category_id]
        coverage_rows.append([
            Paragraph(_escape_xml(f"{category_id}: {category_name}"), style_body),
            Paragraph(_escape_xml(category_coverage["status"]), style_body),
            Paragraph(_escape_xml(category_coverage["modules"]), style_body),
            Paragraph(_escape_xml(category_coverage["not_checked"]), style_body),
        ])
    coverage_table = Table(coverage_rows, colWidths=[1.55 * inch, 1.15 * inch, 2.45 * inch, 2.35 * inch], repeatRows=1)
    coverage_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor("#cbd5e1")),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(Paragraph("<b>Coverage and limitations</b>", style_body_bold))
    story.append(coverage_table)
    story.append(Spacer(1, 8))
    if modules:
        mod_table_data = [["MODULE NAME", "STATUS", "AUTHENTICATION", "DURATION", "ERRORS / LIMITATIONS"]]
        for mod in modules:
            mod_name = _escape_xml(mod.get("module_name", "Unknown"))
            raw_status = str(mod.get("status", "SUCCESS")).upper().replace("_", " ").strip()
            if raw_status == "FAILED":
                raw_status = "ERROR"
            elif raw_status in ("TIMEDOUT", "TIMEOUT"):
                raw_status = "TIMED OUT"
            elif raw_status == "SKIPPED" or raw_status.startswith("NOT RUN "):
                raw_status = "NOT RUN"
            elif raw_status == "NOT APPLICABLE":
                raw_status = "NOT APPLICABLE"
            mod_status = _escape_xml(raw_status)
            mod_data = mod.get("data") if isinstance(mod.get("data"), dict) else {}
            auth_status = _escape_xml(mod_data.get("authentication_status", "Not authenticated"))
            notes = mod.get("errors") or mod.get("warnings") or []
            if isinstance(notes, str):
                notes = [notes]
            module_budget = mod_data.get("module_timeout_seconds")
            module_attempts = mod_data.get("module_attempts")
            if module_budget is not None:
                notes = list(notes) + [
                    f"Budget used: {float(module_budget):g}s per attempt; "
                    f"attempts: {module_attempts or 1}/2."
                ]
            if raw_status == "TIMED OUT":
                notes = list(notes) + [
                    "This module can be re-run with a higher module budget."
                ]
            if not notes and isinstance(mod.get("data"), dict) and mod["data"].get("reason"):
                notes = [str(mod["data"]["reason"])]
            if not notes and raw_status in ("ERROR", "TIMED OUT", "NOT RUN", "NOT APPLICABLE"):
                notes = ["No execution reason recorded (legacy result)."]
            err_text = _escape_xml("; ".join(str(note) for note in notes)) if notes else "None (Clean Execution)"
            mod_table_data.append([
                Paragraph(mod_name, style_body),
                Paragraph(mod_status, style_body),
                Paragraph(auth_status, style_body),
                Paragraph(
                    f"{mod.get('duration_seconds', 0.0):.2f}s"
                    + (f" / {float(module_budget):g}s budget" if module_budget is not None else ""),
                    style_body,
                ),
                Paragraph(err_text, style_body),
            ])
        mod_table = Table(
            mod_table_data,
            colWidths=[2.05 * inch, 1.2 * inch, 1.0 * inch, 0.6 * inch, 2.65 * inch],
            repeatRows=1,
        )
        mod_table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
                ("BOX", (0, 0), (-1, -1), 1, colors.HexColor("#cbd5e1")),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ])
        )
        story.append(mod_table)
    else:
        story.append(Paragraph("<i>No pipeline module trace records available.</i>", style_body))

    story.append(Spacer(1, 10))
    reviewed_findings = [
        finding for finding in findings
        if finding.get("human_review_decision") in {"FALSE_POSITIVE", "ACCEPTED_RISK"}
    ]
    if reviewed_findings:
        story.append(Paragraph(f"{sec_idx}. Appendix: Human-reviewed exclusions", style_heading))
        sec_idx += 1
        story.append(Paragraph(
            "These findings were excluded from posture scoring after a human review. "
            "The review decision, reviewer, and note are retained below.",
            style_body,
        ))
        story.append(Spacer(1, 6))
        review_rows = [[
            Paragraph("<b>Finding</b>", style_body),
            Paragraph("<b>Decision</b>", style_body),
            Paragraph("<b>Reviewed by</b>", style_body),
            Paragraph("<b>Review note</b>", style_body),
        ]]
        for finding in reviewed_findings:
            review_rows.append([
                Paragraph(_escape_xml(f"{finding.get('title', 'Untitled')} ({finding.get('fingerprint', 'no fingerprint')})"), style_body),
                Paragraph(_escape_xml(str(finding.get("human_review_decision", "")).replace("_", " ")), style_body),
                Paragraph(_escape_xml(finding.get("human_review_reviewer", "")), style_body),
                Paragraph(_escape_xml(finding.get("human_review_note", "")), style_body),
            ])
        review_table = Table(
            review_rows,
            colWidths=[2.0 * inch, 1.15 * inch, 1.2 * inch, 3.2 * inch],
            repeatRows=1,
        )
        review_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor("#cbd5e1")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(review_table)

    story.append(Spacer(1, 10))
    story.append(Paragraph("<b>Retest</b>", style_body_bold))
    story.append(Paragraph(
        f"Retest date: ____________________ &nbsp;&nbsp; Assessor: {_escape_xml(report_author)}"
        f"{f' ({_escape_xml(report_organization)})' if report_organization else ''}<br/>"
        "Retest evidence and status: __________________________________________________________",
        style_body,
    ))

    # 8. Legal & Ethical Disclaimer Footer
    story.append(Spacer(1, 18))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#cbd5e1"), spaceAfter=8))
    disclaimer_text = (
        "<b>Ethical Notice &amp; Assessment Scope:</b> This report was generated automatically by the Web VAPT Framework "
        "strictly for authorized defensive security assessments. The findings represent point-in-time observations. "
        f"All checks are read-only and low-impact. OWASP Top 10:{OWASP_VERSION} and WSTG v4.2 are references only; manual testing is required, and automated scanning cannot find every vulnerability."
    )
    story.append(Paragraph(disclaimer_text, style_subtitle))

    # Build Document
    try:
        doc.build(
            story,
            canvasmaker=lambda *args, **kwargs: _create_numbered_canvas(
                *args,
                assessment_id=str(scan_id),
                author=report_author,
                organization=report_organization,
                **kwargs,
            ),
        )
        logger.info(f"Generated assessment PDF report at: {target_file}")
        return str(target_file)
    except Exception as e:
        logger.error(f"Failed to generate PDF report: {e}")
        raise


def generate_retest_report_pdf(
    comparison: Dict[str, Any],
    before_assessment: Dict[str, Any],
    after_assessment: Dict[str, Any],
    output_path: Optional[Path] = None,
) -> str:
    """Generate a PDF showing fingerprint-matched retest outcomes and remaining work."""
    config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    before_id = str(before_assessment.get("id", "unknown"))
    after_id = str(after_assessment.get("id", "unknown"))
    report_author, report_organization = _report_identity(after_assessment)
    target_file = Path(output_path) if output_path else (
        config.REPORTS_DIR / f"Retest_{before_id[:8]}_{after_id[:8]}.pdf"
    )
    doc = SimpleDocTemplate(
        str(target_file),
        pagesize=letter,
        leftMargin=36,
        rightMargin=36,
        topMargin=50,
        bottomMargin=42,
    )
    doc.author = report_author
    doc.title = "Web VAPT Retest Assessment Report"
    doc.creator = "Web VAPT Framework"
    doc.subject = f"Organization: {report_organization}" if report_organization else ""

    styles = getSampleStyleSheet()
    heading = ParagraphStyle(
        "RetestHeading",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#0f172a"),
        spaceBefore=10,
        spaceAfter=6,
    )
    body = ParagraphStyle(
        "RetestBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=13,
        textColor=colors.HexColor("#334155"),
    )
    story = [
        Paragraph("Retest Report", styles["Title"]),
        Paragraph("Web VAPT Framework | Fingerprint-based assessment comparison", body),
        Spacer(1, 10),
        Paragraph(f"<b>Target:</b> {_escape_xml(redact_sensitive_data(comparison.get('target', 'Not recorded')))}", body),
        Paragraph(f"<b>Baseline assessment:</b> {_escape_xml(before_id)}", body),
        Paragraph(f"<b>Retest assessment:</b> {_escape_xml(after_id)}", body),
        Paragraph(f"<b>Prepared by:</b> {_escape_xml(report_author)}", body),
        Paragraph(f"<b>Organization:</b> {_escape_xml(report_organization)}", body) if report_organization else Spacer(1, 1),
        Paragraph(
            f"<b>Retest assessor:</b> {_escape_xml(report_author)}"
            f"{f' ({_escape_xml(report_organization)})' if report_organization else ''}",
            body,
        ),
        Paragraph(f"<b>Generated (local time):</b> {_escape_xml(datetime.now(IST).strftime('%d-%m-%Y %I:%M %p IST'))}", body),
        Spacer(1, 10),
        Paragraph("Before / after summary", heading),
    ]
    counts = comparison.get("counts") or {}
    summary = Table(
        [
            ["Fixed", "Still open", "New"],
            [str(counts.get("Fixed", 0)), str(counts.get("Still open", 0)), str(counts.get("New", 0))],
        ],
        colWidths=[2.25 * inch] * 3,
    )
    summary.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor("#cbd5e1")),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([summary, Spacer(1, 10), Paragraph("Retest status table", heading)])
    rows = [[
        Paragraph("<b>Status</b>", body),
        Paragraph("<b>Finding</b>", body),
        Paragraph("<b>Severity</b>", body),
        Paragraph("<b>Fingerprint</b>", body),
    ]]
    for item in comparison.get("items", []):
        rows.append([
            Paragraph(_escape_xml(item.get("retest_status", "")), body),
            Paragraph(_escape_xml(item.get("title", "Untitled")), body),
            Paragraph(_escape_xml(item.get("severity", "INFO")), body),
            Paragraph(_escape_xml(item.get("fingerprint", "")), body),
        ])
    if len(rows) == 1:
        story.append(Paragraph("<i>None identified in the modules that ran.</i>", body))
    else:
        status_table = Table(rows, colWidths=[1.0 * inch, 3.25 * inch, 0.9 * inch, 1.6 * inch], repeatRows=1)
        status_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
            ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor("#cbd5e1")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(status_table)
    remaining = [
        item for item in comparison.get("items", [])
        if item.get("retest_status") in {"Still open", "New"}
    ]
    story.extend([Spacer(1, 10), Paragraph("Remaining remediation", heading)])
    if not remaining:
        story.append(Paragraph("No remaining findings were identified in the modules that ran.", body))
    else:
        for item in remaining:
            story.append(Paragraph(
                f"<b>{_escape_xml(item.get('title', 'Untitled'))}</b> "
                f"({_escape_xml(item.get('retest_status', ''))})<br/>"
                f"{_escape_xml(item.get('recommendation') or 'Manual remediation guidance was not recorded.')}",
                body,
            ))
            story.append(Spacer(1, 4))

    doc.build(
        story,
        canvasmaker=lambda *args, **kwargs: _create_numbered_canvas(
            *args,
            assessment_id=f"Retest {before_id[:8]} -> {after_id[:8]}",
            author=report_author,
            organization=report_organization,
            **kwargs,
        ),
    )
    logger.info("Generated retest PDF report at: %s", target_file)
    return str(target_file)
