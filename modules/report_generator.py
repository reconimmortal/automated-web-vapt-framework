"""Automated PDF Assessment Report Generator for Web VAPT Framework.

Generates professional, styled PDF vulnerability assessment reports using ReportLab,
complete with executive summary, risk metric cards, finding details, and remediation guidance.
"""

from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from config import config
from core.scan_plan import CORE_MODULES
from core.owasp import OWASP_2025_CATEGORIES, OWASP_COVERAGE, OWASP_VERSION
from core.owasp import map_finding_to_owasp
from core.redaction import redact_sensitive_data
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
        return parsed.astimezone().strftime("%Y-%m-%d %I:%M:%S %p %Z")
    except (TypeError, ValueError):
        return str(value)


class _NumberedCanvas(Canvas):
    def __init__(self, *args: Any, assessment_id: str, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.assessment_id = assessment_id
        self._saved_page_states: List[Dict[str, Any]] = []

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
        self.drawString(36, 16, "Confidential")
        self.drawRightString(width - 36, 16, f"Page {self._pageNumber} of {page_total}")
        self.restoreState()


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
    auth_id = engagement.get("authorization_reference") or assessment.get("authorization_id") or "Not recorded"
    scan_profile = assessment.get("scan_profile") or options.get("scan_profile") or "STANDARD"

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
    story.append(Paragraph(f"<b>Prepared by:</b> Logeshwaran", style_body))
    story.append(Paragraph(f"<b>Scan profile:</b> {_escape_xml(str(scan_profile))}", style_body))
    story.append(Paragraph(f"<b>Authorization reference:</b> {_escape_xml(str(auth_id))}", style_body))
    story.append(Paragraph(f"<b>Assessment window:</b> {_escape_xml(_local_datetime(assessment.get('start_time')))} to {_escape_xml(_local_datetime(assessment.get('end_time')))}", style_body))
    story.append(Paragraph(f"<b>Generated (local time):</b> {_escape_xml(datetime.now().astimezone().strftime('%Y-%m-%d %I:%M:%S %p %Z'))}", style_body))
    story.append(PageBreak())

    # 2. Executive Assessment Overview Table
    # Only surface real database values. Non-terminal or missing metrics render as "—"
    # instead of fabricating 100/100, 100% coverage, HIGH confidence, or COMPLETE.
    start_time = _local_datetime(assessment.get("start_time"))
    end_time = _local_datetime(assessment.get("end_time")) if assessment.get("end_time") else "In Progress"
    risk_level = (assessment.get("risk_level") or "N/A").upper()
    sec_score = assessment.get("security_score")
    assessment_status_db = str(assessment.get("status", "")).upper()
    assessment_status = str(assessment.get("assessment_status", "")).upper()

    cov_raw = assessment.get("assessment_coverage")
    if cov_raw is None or assessment_status_db not in ("COMPLETED",):
        coverage = None
    else:
        try:
            coverage = round(float(cov_raw), 1)
        except (ValueError, TypeError):
            coverage = None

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

    raw_target = _escape_xml(redact_sensitive_data(assessment.get("target", "N/A")))
    normalized_target = _escape_xml(redact_sensitive_data(assessment.get("normalized_url", raw_target)))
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

    meta_table_data = [
        [
            Paragraph("<b>Target (Original):</b>", style_body),
            Paragraph(f"<b>{raw_target}</b>", style_body),
            Paragraph("<b>Assessment ID:</b>", style_body),
            Paragraph(_escape_xml(str(scan_id)), style_body),
        ],
        [
            Paragraph("<b>Normalized Target:</b>", style_body),
            Paragraph(f"<b>{normalized_target}</b>", style_body),
            Paragraph("<b>Authorization Ref:</b>", style_body),
            Paragraph(_escape_xml(str(auth_id)), style_body),
        ],
        [
            Paragraph("<b>Scan Profile:</b>", style_body),
            Paragraph(f"<b>{_escape_xml(scan_profile)}</b>", style_body),
            Paragraph("<b>Assessment Status:</b>", style_body),
            Paragraph(f"<b>{status}</b>", style_body_bold),
        ],
        [
            Paragraph("<b>Assessment Coverage:</b>", style_body),
            Paragraph(f"<b>{coverage if coverage is not None else '—'}%</b>", style_body_bold),
            Paragraph("<b>Assessment Confidence:</b>", style_body),
            Paragraph(f"<b>{conf}</b>", style_body_bold),
        ],
        [
            Paragraph("<b>Start / End Time:</b>", style_body),
            Paragraph(f"{_escape_xml(start_time)} &rarr; {_escape_xml(end_time)}", style_body),
            Paragraph("<b>Security Posture Score:</b>", style_body),
            Paragraph(
                f"<b>{_escape_xml(score_display)}</b> "
                f"(<font color='{_get_severity_color(risk_level).hexval()}'><b>{_escape_xml(risk_level)}</b></font>)",
                style_body_bold,
            ),
        ],
    ]

    has_warning_row = False
    if warning:
        has_warning_row = True
        meta_table_data.append([
            Paragraph("<b>Assessment Warning:</b>", style_body),
            Paragraph(f"<font color='#dc2626'><b>{_escape_xml(warning)}</b></font>", style_body),
            Paragraph("", style_body),
            Paragraph("", style_body),
        ])

    meta_table = Table(meta_table_data, colWidths=[1.4 * inch, 2.4 * inch, 1.4 * inch, 2.3 * inch])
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
        f"<b>{_escape_xml(str(coverage if coverage is not None else 'Not recorded'))}%</b> module coverage. "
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

    def as_display_list(value: Any) -> str:
        if isinstance(value, str):
            entries = [item.strip() for item in value.replace(",", "\n").splitlines() if item.strip()]
        elif isinstance(value, (list, tuple, set)):
            entries = [str(item).strip() for item in value if str(item).strip()]
        else:
            entries = []
        return ", ".join(entries) if entries else "Not separately recorded"

    testing_window = "Not recorded"
    if engagement.get("window_start") or engagement.get("window_end"):
        testing_window = (
            f"{engagement.get('window_start') or 'Not recorded'} to "
            f"{engagement.get('window_end') or 'Not recorded'}"
        )
    module_names_used = sorted({
        str(module.get("module_name"))
        for module in (modules or [])
        if str(module.get("status", "")).upper().replace("_", " ") not in ("NOT RUN", "SKIPPED")
    })
    story.append(Paragraph(
        f"<b>In-scope domains:</b> {_escape_xml(as_display_list(engagement.get('in_scope_domains')))}<br/>"
        f"<b>In-scope IPs:</b> {_escape_xml(as_display_list(engagement.get('in_scope_ips')))}<br/>"
        f"<b>Out-of-scope:</b> {_escape_xml(as_display_list(engagement.get('out_of_scope')))}<br/>"
        f"<b>Testing window:</b> {_escape_xml(testing_window)}<br/>"
        f"<b>Profile:</b> {_escape_xml(str(scan_profile))}<br/>"
        f"<b>Standards:</b> OWASP Top 10:{OWASP_VERSION}; OWASP WSTG v4.2<br/>"
        "<b>Method:</b> Passive or low-impact, read-only checks; no exploit payloads or destructive testing.<br/>"
        f"<b>Modules recorded:</b> {_escape_xml(as_display_list(module_names_used))}",
        style_body,
    ))
    story.append(Spacer(1, 8))
    story.append(Paragraph(f"{sec_idx}. Severity Summary and Coverage", style_heading))
    sec_idx += 1
    breakdown_data = [
        ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "IN-SCOPE CONFIRMED", "COVERAGE"],
        [
            str(crit_cnt),
            str(high_cnt),
            str(med_cnt),
            str(low_cnt),
            str(info_cnt),
            str(len(confirmed_findings)),
            f"{coverage}%",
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

    def _render_finding_card(idx_num: int, finding: Dict[str, Any]) -> Table:
        sev = str(finding.get("severity", "INFO")).upper()
        sev_color = _get_severity_color(sev)
        status_val = str(finding.get("verification_status") or finding.get("status", "CONFIRMED")).upper()
        ftype_val = str(finding.get("classification") or finding.get("finding_type", "VULNERABILITY")).upper()
        scope_val = str(finding.get("scope", "TARGET_DOMAIN")).upper()

        card_elements = []
        title_clean = _escape_xml(finding.get("title", "Untitled Finding"))
        kev_badge = " &bull; <font color='#dc2626'><b>[CISA KEV]</b></font>" if finding.get("cisa_kev") else ""
        header_text = (
            f"<b>#{idx_num}. {title_clean}</b> &nbsp;&nbsp; "
            f"<font color='{sev_color.hexval()}'><b>[{sev}]</b></font> &bull; "
            f"<i>Class: {ftype_val}</i> &bull; "
            f"<i>Status: {status_val}</i> &bull; "
            f"<i>{_escape_xml(finding.get('confidence_level') or ('Informational' if sev == 'INFO' else 'Likely'))}</i>{kev_badge}"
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
        if checked_url:
            card_elements.append(Paragraph(f"<b>URL checked:</b> {_escape_xml(redact_sensitive_data(checked_url))}", style_body))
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
        remediation = finding.get("remediation_details") or {}
        if remediation:
            steps = remediation.get("steps") or []
            if steps:
                card_elements.append(Paragraph(
                    "<b>Fix steps:</b><br/>" + "<br/>".join(
                        f"{index}. {_escape_xml(step)}" for index, step in enumerate(steps, 1)
                    ),
                    style_body,
                ))
            if remediation.get("example"):
                card_elements.append(Paragraph(
                    f"<b>Example:</b> {_escape_xml(remediation['example'])}",
                    style_body,
                ))
            if remediation.get("verification"):
                card_elements.append(Paragraph(
                    f"<b>Verify:</b> {_escape_xml(remediation['verification'])}",
                    style_body,
                ))
            references = remediation.get("references") or []
            if references:
                card_elements.append(Paragraph(
                    f"<b>References:</b> {_escape_xml('; '.join(references))}",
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
            meta_items.append(f"<b>CVSS:</b> {finding['cvss']}")
        if finding.get("epss_percentile") is not None:
            meta_items.append(f"<b>EPSS:</b> {float(finding['epss_percentile'])*100:.1f}%")
        if finding.get("confidence"):
            meta_items.append(f"<b>Confidence:</b> {_escape_xml(finding['confidence'])}")
        meta_items.append(f"<b>OWASP list:</b> {OWASP_VERSION}")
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
    summary_rows = [[
        Paragraph("<b>ID</b>", style_body),
        Paragraph("<b>Title</b>", style_body),
        Paragraph("<b>Severity</b>", style_body),
        Paragraph("<b>OWASP Top 10:2025</b>", style_body),
        Paragraph("<b>Confidence</b>", style_body),
        Paragraph("<b>Status</b>", style_body),
    ]]
    for idx, finding in enumerate(confirmed_findings + inconclusive_findings + out_of_scope_findings, 1):
        mapped_id, mapped_name = map_finding_to_owasp(
            f"{finding.get('category', '')} {finding.get('title', '')}"
        )
        confidence_label = finding.get("confidence_level") or (
            "Informational" if str(finding.get("severity", "")).upper() == "INFO" else "Likely"
        )
        status_label = finding.get("verification_status") or finding.get("status") or "Observed"
        summary_rows.append([
            Paragraph(_escape_xml(str(finding.get("finding_id") or idx)), style_body),
            Paragraph(_escape_xml(finding.get("title", "Untitled")), style_body),
            Paragraph(_escape_xml(str(finding.get("severity", "INFO"))), style_body),
            Paragraph(_escape_xml(f"{mapped_id}:{OWASP_VERSION} {mapped_name}"), style_body),
            Paragraph(_escape_xml(str(confidence_label)), style_body),
            Paragraph(_escape_xml(str(status_label)), style_body),
        ])
    findings_summary = Table(
        summary_rows,
        colWidths=[0.6 * inch, 1.8 * inch, 0.65 * inch, 1.8 * inch, 1.0 * inch, 1.15 * inch],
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
        for idx, finding in enumerate(confirmed_findings, 1):
            story.append(KeepTogether([_render_finding_card(idx, finding), Spacer(1, 8)]))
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
        for idx, finding in enumerate(inconclusive_findings, 1):
            story.append(KeepTogether([_render_finding_card(idx, finding), Spacer(1, 8)]))

    # 6. Out-of-Scope Findings
    if out_of_scope_findings:
        story.append(Spacer(1, 8))
        story.append(Paragraph(f"{sec_idx}. Out-of-Scope &amp; External Infrastructure Observations ({len(out_of_scope_findings)})", style_heading))
        sec_idx += 1
        for idx, finding in enumerate(out_of_scope_findings, 1):
            story.append(KeepTogether([_render_finding_card(idx, finding), Spacer(1, 8)]))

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
        mod_table_data = [["MODULE NAME", "STATUS", "DURATION", "ERRORS / LIMITATIONS"]]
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
            notes = mod.get("errors") or mod.get("warnings") or []
            if isinstance(notes, str):
                notes = [notes]
            if not notes and isinstance(mod.get("data"), dict) and mod["data"].get("reason"):
                notes = [str(mod["data"]["reason"])]
            if not notes and raw_status in ("ERROR", "TIMED OUT", "NOT RUN", "NOT APPLICABLE"):
                notes = ["No execution reason recorded (legacy result)."]
            err_text = _escape_xml("; ".join(str(note) for note in notes)) if notes else "None (Clean Execution)"
            mod_table_data.append([
                Paragraph(mod_name, style_body),
                Paragraph(mod_status, style_body),
                Paragraph(f"{mod.get('duration_seconds', 0.0):.2f}s", style_body),
                Paragraph(err_text, style_body),
            ])
        mod_table = Table(mod_table_data, colWidths=[2.5 * inch, 1.1 * inch, 1.0 * inch, 2.9 * inch], repeatRows=1)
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
        "Retest date: ____________________ &nbsp;&nbsp; Assessor: ____________________<br/>"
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
            canvasmaker=lambda *args, **kwargs: _NumberedCanvas(
                *args, assessment_id=str(scan_id), **kwargs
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
        Paragraph(f"<b>Generated (local time):</b> {_escape_xml(datetime.now().astimezone().strftime('%Y-%m-%d %I:%M:%S %p %Z'))}", body),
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
        canvasmaker=lambda *args, **kwargs: _NumberedCanvas(
            *args,
            assessment_id=f"Retest {before_id[:8]} -> {after_id[:8]}",
            **kwargs,
        ),
    )
    logger.info("Generated retest PDF report at: %s", target_file)
    return str(target_file)
