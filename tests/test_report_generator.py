"""Unit tests for PDF Report Generator module."""

import base64
import os
from pathlib import Path
import re
import zlib
import pytest
from core.models import FindingType
from modules.report_generator import generate_pdf_report
from core.scan_plan import CORE_MODULES


def test_generate_pdf_report(tmp_path):
    assessment = {
        "id": "11112222-3333-4444-5555-666677778888",
        "target": "https://example.com",
        "normalized_url": "https://example.com/",
        "status": "COMPLETED",
        "start_time": "2026-08-24T12:00:00Z",
        "end_time": "2026-08-24T12:01:00Z",
        "risk_level": "HIGH",
        "security_score": 75.0,
        "critical_count": 0,
        "high_count": 1,
        "medium_count": 1,
        "low_count": 1,
        "info_count": 0,
    }

    findings = [
        {
            "title": "Missing CSP Header",
            "severity": "MEDIUM",
            "category": "Security Headers",
            "description": "CSP is missing from HTTP responses.",
            "evidence": "Header not present.",
            "recommendation": "Add Content-Security-Policy header.",
            "owasp": "A02:2025-Security Misconfiguration",
            "cwe": "CWE-693",
            "cvss": 6.1,
            "impact": "XSS attacks possible.",
            "confidence": "HIGH",
        }
    ]

    modules = [
        {"module_name": "Security Headers & Cookies", "status": "SUCCESS", "duration_seconds": 0.45}
    ]

    pdf_target = tmp_path / "test_report.pdf"
    pdf_path = generate_pdf_report(assessment, findings, modules=modules, output_path=pdf_target)

    assert os.path.exists(pdf_path)
    assert os.path.getsize(pdf_path) > 1000  # Non-empty PDF


def test_failed_connectivity_report_shows_stage_without_score_or_coverage(tmp_path):
    assessment = {
        "id": "failed-connectivity-report",
        "target": "https://connectivity.invalid/",
        "normalized_url": "https://connectivity.invalid/",
        "status": "FAILED",
        "assessment_status": "CONNECTIVITY_FAILURE",
        "start_time": "2026-12-01T06:37:00Z",
        "end_time": "2026-12-01T06:38:00Z",
        "security_score": 91.0,
        "assessment_coverage": 98.0,
        "connectivity_failure_stage": "TLS handshake",
        "connectivity_error_type": "ssl.SSLCertVerificationError",
        "error_message": "TLS failed: certificate or protocol problem",
    }

    path = generate_pdf_report(
        assessment,
        findings=[],
        modules=[],
        output_path=tmp_path / "failed_connectivity.pdf",
    )
    text = _extract_pdf_raw_text(path)

    assert "TLS handshake" in text
    assert "ssl.SSLCertVerificationError" in text
    assert "91.0" not in text
    assert "98.0%" not in text
    assert "Not recorded" in text


def test_generate_pdf_report_with_special_characters_and_html(tmp_path):
    """Verify that findings containing raw XML/HTML characters and payloads do not crash ReportLab."""
    assessment = {
        "id": "22223333-4444-5555-6666-777788889999",
        "target": "https://example.com/app?q=<script>alert(1)&x=2",
        "normalized_url": "https://example.com/app?q=<script>alert(1)&x=2",
        "status": "COMPLETED",
        "start_time": "2026-08-24T12:00:00Z",
        "end_time": "2026-08-24T12:01:00Z",
        "risk_level": "CRITICAL",
        "security_score": 50.0,
        "critical_count": 1,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "info_count": 0,
    }

    findings = [
        {
            "title": "Reflected XSS <script>alert('VAPT')</script> & Cookie Theft",
            "severity": "CRITICAL",
            "category": "Injection Flaws",
            "description": "User input `q` was reflected directly: <script>alert(document.cookie)</script> & <b>test</b>.",
            "evidence": "GET /search?q=<script>alert('xss')</script>&test=1 -> HTTP 200",
            "recommendation": "Encode all dynamic values: replace < with &lt; and > with &gt; & sanitize \" and '.",
            "owasp": "A05:2025-Injection",
            "cwe": "CWE-79",
            "cvss": 9.1,
            "impact": "Session hijack & arbitrary JavaScript execution.",
            "confidence": "HIGH",
        }
    ]

    modules = [
        {"module_name": "Safe Vuln Probing & XSS", "status": "SUCCESS", "duration_seconds": 0.32}
    ]

    pdf_target = tmp_path / "xss_report.pdf"
    pdf_path = generate_pdf_report(assessment, findings, modules=modules, output_path=pdf_target)

    assert os.path.exists(pdf_path)
    assert os.path.getsize(pdf_path) > 1000


def test_generate_pdf_report_with_all_finding_types_and_errors(tmp_path):
    """Verify PDF report generation with confirmed, inconclusive, out-of-scope findings and module errors."""
    assessment = {
        "id": "33334444-5555-6666-7777-888899990000",
        "target": "public-firing-range.appspot.com",
        "normalized_url": "https://public-firing-range.appspot.com/",
        "status": "COMPLETED",
        "start_time": "2026-08-24T12:00:00Z",
        "end_time": "2026-08-24T12:01:00Z",
        "risk_level": "LOW",
        "risk_score": 1.0,
        "security_score": 98.0,
        "critical_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 1,
        "info_count": 2,
    }

    findings = [
        {
            "title": "Server Information Disclosure",
            "severity": "LOW",
            "finding_type": "OBSERVATION",
            "status": "CONFIRMED",
            "scope": "TARGET_DOMAIN",
            "category": "Information Disclosure",
            "description": "Server header exposes nginx version.",
            "evidence": "Server: nginx/1.18.0",
            "recommendation": "Disable Server banner.",
            "owasp": "A02:2025-Security Misconfiguration",
            "cwe": "CWE-200",
            "confidence": "HIGH",
            "source_modules": ["reconnaissance"],
        },
        {
            "title": "Potentially Permitted HTTP PUT Method",
            "severity": "INFO",
            "finding_type": "INCONCLUSIVE",
            "status": "INCONCLUSIVE",
            "scope": "TARGET_DOMAIN",
            "category": "HTTP Methods",
            "description": "PUT returned 200 but readback did not confirm write.",
            "evidence": "PUT returned status 200.",
            "recommendation": "Check endpoint auth.",
            "confidence": "LOW",
            "source_modules": ["http_methods"],
        },
        {
            "title": "Missing DMARC on Platform Domain",
            "severity": "INFO",
            "finding_type": "OBSERVATION",
            "status": "OUT_OF_SCOPE",
            "scope": "PLATFORM_DOMAIN",
            "category": "Security Misconfiguration",
            "description": "Platform domain appspot.com lacks DMARC.",
            "evidence": "TXT record missing on appspot.com",
            "recommendation": "N/A",
            "confidence": "HIGH",
            "source_modules": ["email_security"],
        },
    ]

    modules = [
        {
            "module_name": "Port Scanner & Service Discovery",
            "status": "PARTIAL",
            "duration_seconds": 1.2,
            "errors": ["Port scan connection timed out on filtered ports."],
        },
        {
            "module_name": "Reconnaissance",
            "status": "SUCCESS",
            "duration_seconds": 0.35,
            "errors": [],
        },
    ]

    pdf_target = tmp_path / "comprehensive_report.pdf"
    pdf_path = generate_pdf_report(assessment, findings, modules=modules, output_path=pdf_target)

    assert os.path.exists(pdf_path)
    assert os.path.getsize(pdf_path) > 2000


def _extract_pdf_raw_text(pdf_path: str | Path) -> str:
    with open(pdf_path, "rb") as f:
        data = f.read()
    texts = []
    idx = 0
    while True:
        s = data.find(b"stream", idx)
        if s == -1:
            break
        e = data.find(b"endstream", s)
        raw = data[s + 6 : e].strip()
        idx = e + 9
        if not raw.endswith(b"~>"):
            raw += b"~>"
        try:
            dec = base64.a85decode(raw, adobe=True)
            decomp = zlib.decompress(dec)
            stream_str = decomp.decode("latin-1", errors="ignore")
            for m in re.finditer(r"\((.*?)\)\s*Tj", stream_str):
                texts.append(m.group(1))
        except Exception:
            pass
    return " ".join(texts)


def test_pdf_report_high_confidence_complete_status(tmp_path):
    """Verify Coverage 90-100% produces HIGH confidence, COMPLETE status, and no warning in PDF."""
    assessment = {
        "id": "aaaa1111-bbbb-cccc-dddd-eeeeffff0001",
        "target": "https://example-high.com",
        "normalized_url": "https://example-high.com/",
        "status": "COMPLETED",
        "start_time": "2026-09-09T10:00:00Z",
        "end_time": "2026-09-09T10:05:00Z",
        "risk_level": "LOW",
        "security_score": 95.0,
        "assessment_coverage": 95.0,
    }
    pdf_target = tmp_path / "report_high.pdf"
    pdf_path = generate_pdf_report(assessment, findings=[], modules=[], output_path=pdf_target)
    assert os.path.exists(pdf_path)

    pdf_text = _extract_pdf_raw_text(pdf_path)
    assert "Assessment Confidence:" in pdf_text
    assert "HIGH" in pdf_text
    assert "Assessment Status:" in pdf_text
    assert "COMPLETE" in pdf_text
    assert "PARTIAL ASSESSMENT" not in pdf_text
    assert "Security posture may not represent the complete target security state." not in pdf_text


def test_pdf_report_medium_confidence_partial_status(tmp_path):
    """Verify Coverage 70-89% produces MEDIUM confidence, PARTIAL status, and no warning in PDF."""
    assessment = {
        "id": "aaaa1111-bbbb-cccc-dddd-eeeeffff0002",
        "target": "https://example-medium.com",
        "normalized_url": "https://example-medium.com/",
        "status": "COMPLETED",
        "start_time": "2026-09-09T10:00:00Z",
        "end_time": "2026-09-09T10:05:00Z",
        "risk_level": "MEDIUM",
        "security_score": 80.0,
        "assessment_coverage": 75.0,
    }
    pdf_target = tmp_path / "report_medium.pdf"
    pdf_path = generate_pdf_report(assessment, findings=[], modules=[], output_path=pdf_target)
    assert os.path.exists(pdf_path)

    pdf_text = _extract_pdf_raw_text(pdf_path)
    assert "Assessment Confidence:" in pdf_text
    assert "MEDIUM" in pdf_text
    assert "Assessment Status:" in pdf_text
    assert "PARTIAL" in pdf_text
    assert "Security posture may not represent the complete target security state." not in pdf_text


def test_pdf_report_low_confidence_partial_status_and_warning(tmp_path):
    """Verify Coverage < 70% produces LOW confidence, PARTIAL status, and prominent warning in PDF."""
    assessment = {
        "id": "aaaa1111-bbbb-cccc-dddd-eeeeffff0003",
        "target": "https://example-low.com",
        "normalized_url": "https://example-low.com/",
        "status": "COMPLETED",
        "start_time": "2026-09-09T10:00:00Z",
        "end_time": "2026-09-09T10:05:00Z",
        "risk_level": "HIGH",
        "security_score": 60.0,
        "assessment_coverage": 50.0,
    }
    pdf_target = tmp_path / "report_low.pdf"
    pdf_path = generate_pdf_report(assessment, findings=[], modules=[], output_path=pdf_target)
    assert os.path.exists(pdf_path)

    pdf_text = _extract_pdf_raw_text(pdf_path)
    assert "Assessment Confidence:" in pdf_text
    assert "LOW" in pdf_text
    assert "Assessment Status:" in pdf_text
    assert "PARTIAL" in pdf_text
    assert "PARTIAL ASSESSMENT" in pdf_text
    assert "Security posture may not represent the complete target security state." in pdf_text


def test_pdf_report_exact_user_scenario_37_5_percent(tmp_path):
    """Regression test specifically for 37.5% coverage scenario."""
    assessment = {
        "id": "a3ddfbaf-b1a0-4833-9109-796e7aec6eee",
        "target": "https://demo.testfire.net/",
        "normalized_url": "https://demo.testfire.net/",
        "status": "COMPLETED",
        "start_time": "2026-09-08T16:15:13.850879+00:00",
        "end_time": "2026-09-08T16:18:27.925091+00:00",
        "risk_level": "CRITICAL",
        "risk_score": 18.0,
        "security_score": 59.0,
        "assessment_coverage": 37.5,
    }
    pdf_target = tmp_path / "report_37_5.pdf"
    pdf_path = generate_pdf_report(assessment, findings=[], modules=[], output_path=pdf_target)
    assert os.path.exists(pdf_path)

    pdf_text = _extract_pdf_raw_text(pdf_path)
    # Partial assessments must not show a numeric posture score.
    assert "37.5%" in pdf_text
    assert "Not scored: insufficient coverage" in pdf_text
    assert "59.0 / 100" not in pdf_text
    assert "Not scored: insufficient coverage (37.5%) (CRITICAL)" not in pdf_text
    assert "CRITICAL" in pdf_text
    assert "Assessment Confidence:" in pdf_text
    assert "LOW" in pdf_text
    assert "Assessment Status:" in pdf_text
    assert "PARTIAL" in pdf_text
    assert "PARTIAL ASSESSMENT" in pdf_text
    assert "Security posture may not represent the complete target security state." in pdf_text


def test_pdf_labels_owasp_2025_and_confidence(tmp_path):
    assessment = {
        "id": "test-2025",
        "target": "http://127.0.0.1:8080/",
        "normalized_url": "http://127.0.0.1:8080/",
        "status": "COMPLETED",
        "assessment_status": "COMPLETE",
        "assessment_coverage": 100.0,
        "security_score": 90.0,
    }
    finding = {
        "title": "Missing Content-Security-Policy",
        "severity": "LOW",
        "category": "Security Headers",
        "description": "CSP was not present in the baseline response.",
        "evidence": "GET / returned no Content-Security-Policy header.",
        "url_checked": "http://127.0.0.1:8080/",
        "confidence_level": "Likely",
        "false_positive_notes": "Check any upstream proxy policy.",
        "recommendation": "Set a suitable CSP.",
        "owasp": "A02:2025 Security Misconfiguration",
        "owasp_id": "A02",
        "owasp_name": "Security Misconfiguration",
        "owasp_version": "2025",
        "remediation_details": {
            "steps": ["Set the header.", "Retest the response."],
            "example": "Use a server configuration directive.",
            "verification": "Repeat a GET request.",
            "references": ["HTTP Headers Cheat Sheet"],
        },
    }
    modules = [
        {"module_name": name, "status": "SUCCESS", "errors": [], "duration_seconds": 0.1}
        for name in CORE_MODULES
    ]
    path = generate_pdf_report(
        assessment,
        [finding],
        modules=modules,
        output_path=tmp_path / "report_2025.pdf",
    )
    text = _extract_pdf_raw_text(Path(path))
    assert "OWASP Top 10:2025" in text
    assert "A02:2025 Security Misconfiguration" in text
    assert "Likely" in text
    assert "Coverage and limitations" in text
    assert "A01: Broken Access Control" in text
    assert "2021" not in text
    assert "Prepared by" in text
    assert "Page 1 of" in text


def test_pdf_module_error_reason_is_not_truncated(tmp_path):
    reason = (
        "Not run (time limit): the overall 60s scan limit was reached before this module started. "
        "END_OF_REASON_MARKER"
    )
    path = generate_pdf_report(
        {
            "id": "test-reason",
            "target": "http://127.0.0.1:8080/",
            "normalized_url": "http://127.0.0.1:8080/",
            "status": "COMPLETED",
            "assessment_status": "PARTIAL",
            "assessment_coverage": 20.0,
            "security_score": 100.0,
        },
        [],
        modules=[{
            "module_name": "A slow optional module",
            "status": "NOT RUN (TIME LIMIT)",
            "duration_seconds": 0.0,
            "errors": [reason],
        }, {
            "module_name": "Threat Intelligence & Reputation",
            "status": "TIMED OUT",
            "duration_seconds": 30.0,
            "data": {"module_timeout_seconds": 15, "module_attempts": 2},
            "errors": ["Module can be re-run with a higher module budget."],
        }],
        output_path=tmp_path / "module_reason.pdf",
    )
    text = _extract_pdf_raw_text(Path(path))
    assert "Not run \\(time limit\\)" in text
    assert "END_OF_REASON_MARKER" in text
    assert "Not scored: insufficient coverage" in text
    assert "Budget used: 15s per attempt; attempts: 2/2." in text
    assert "This module can be re-run with a higher module budget." in text
    assert "Page 1 of" in text


def test_pdf_author_scope_ids_timestamps_and_footer_metadata(tmp_path):
    assessment = {
        "id": "11112222-3333-4444-5555-666677778888",
        "target": "http://127.0.0.1:8080/",
        "normalized_url": "http://127.0.0.1:8080/",
        "status": "COMPLETED",
        "assessment_status": "COMPLETE",
        "assessment_coverage": 100.0,
        "security_score": 82.0,
        "start_time": "2026-11-29T02:37:00Z",
        "end_time": "2026-11-29T02:40:00Z",
        "options": {
            "authenticated_scan": True,
            "report_author": "Outer Author",
            "report_organization": "Outer Organization",
            "engagement_profile": {
                "report_author": "Logeshwaran",
                "report_organization": "Local Fixture Lab",
                "in_scope_ips": ["127.0.0.1"],
                "out_of_scope": ["192.168.1.1"],
                "window_start": "2026-11-29",
                "window_end": "2026-11-30",
            },
        },
    }
    finding_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    findings = [{
        "finding_id": finding_uuid,
        "title": "Missing HSTS",
        "severity": "MEDIUM",
        "finding_type": "MISCONFIGURATION",
        "classification": "MISCONFIGURATION",
        "status": "CONFIRMED",
        "verification_status": "CONFIRMED",
        "validated": True,
        "confidence_level": "Confirmed",
        "category": "Security Headers",
        "description": "HSTS was not present in the local fixture response.",
        "evidence": "GET / returned no Strict-Transport-Security header.",
        "recommendation": "Configure the approved HSTS policy.",
        "target": "http://127.0.0.1:8080/",
        "cvss": 4.3,
    }]
    modules = [
        {
            "module_name": name,
            "status": "SUCCESS",
            "errors": [],
            "data": {"authentication_status": "Not authenticated"},
        }
        for name in CORE_MODULES
    ]
    modules.append({
        "module_name": "Authenticated Passive Checks",
        "status": "SUCCESS",
        "errors": [],
        "data": {"authentication_status": "Authenticated"},
    })
    modules.append({
        "module_name": "Port & Service Discovery",
        "status": "NOT_APPLICABLE",
        "errors": [],
        "data": {"authentication_status": "Not authenticated"},
    })

    path = generate_pdf_report(
        assessment,
        findings,
        modules=modules,
        output_path=tmp_path / "attributed_report.pdf",
    )
    text = _extract_pdf_raw_text(Path(path))
    pdf_bytes = Path(path).read_bytes()

    assert "Prepared by Logeshwaran" in text
    assert "Local Fixture Lab" in text
    assert "127.0.0.1" in text
    assert "192.168.1.1" in text
    assert "29-11-2026 08:07 AM IST" in text
    assert "VAPT-001" in text
    assert finding_uuid not in text
    assert re.search(r"CVSS\s+\\\(estimated\\\):\s+4\.3", text)
    assert "CONFIRMED" not in text
    assert "Assessment window:" in text
    assert "Authenticated Passive Checks" in text
    assert "Authenticated" in text
    assert "explicit written permission covering the test account is required" in text
    normalized_text = re.sub(r"\s+", " ", text)
    assert "NOT APPLICABLE" in normalized_text
    assert "NOT APPLI CABLE" not in normalized_text
    assert text.count("Security Vulnerability Assessment Report") == 1
    assert b"/Author (Logeshwaran)" in pdf_bytes
    assert b"Local Fixture Lab" in pdf_bytes

    page_footers = re.findall(
        r"Prepared by Logeshwaran \| Confidential \| Page (\d+) of (\d+)",
        text,
    )
    assert page_footers
    page_count = int(page_footers[0][1])
    assert len(page_footers) == page_count
    assert [int(page) for page, _ in page_footers] == list(range(1, page_count + 1))


def test_pdf_missing_scope_and_bug_bounty_warning(tmp_path):
    path = generate_pdf_report(
        {
            "id": "local-bounty",
            "target": "http://127.0.0.1:8080/",
            "normalized_url": "http://127.0.0.1:8080/",
            "status": "COMPLETED",
            "options": {
                "engagement_profile": {
                    "type": "Bug bounty",
                    "policy_reference": "local fixture policy",
                },
            },
        },
        [{
            "title": "Informational observation",
            "severity": "INFO",
            "finding_type": "INFORMATIONAL",
            "classification": "INFORMATIONAL",
            "status": "OBSERVED",
            "description": "Informational only.",
            "evidence": "Local fixture response observed.",
            "recommendation": "No change required.",
            "target": "http://127.0.0.1:8080/",
        }],
        output_path=tmp_path / "missing_scope_report.pdf",
    )
    text = _extract_pdf_raw_text(Path(path))

    assert "Authorization scope not recorded" in text
    assert "Not provided by operator" in text
    assert (
        "Missing security headers and informational findings are often out of scope or ineligible for rewards. "
        "Read the program policy before submitting."
    ) in text
    assert "Not scored" in text


def test_pdf_contains_complete_remediation_for_every_finding_type(tmp_path):
    findings = []
    for index, finding_type in enumerate(FindingType, 1):
        findings.append({
            "finding_id": f"uuid-finding-{index}",
            "title": f"Fixture finding {finding_type.value}",
            "severity": "INFO" if finding_type == FindingType.INFORMATIONAL else "MEDIUM",
            "finding_type": finding_type.value,
            "classification": finding_type.value,
            "status": (
                "INCONCLUSIVE"
                if finding_type == FindingType.INCONCLUSIVE
                else "OBSERVED"
                if finding_type in (FindingType.OBSERVATION, FindingType.INFORMATIONAL)
                else "CONFIRMED"
            ),
            "description": f"Local fixture description for {finding_type.value}.",
            "evidence": "Local fixture evidence only.",
            "recommendation": "Review the finding-specific safe remediation guidance.",
            "target": "http://127.0.0.1:8080/",
        })

    path = generate_pdf_report(
        {
            "id": "local-remediation",
            "target": "http://127.0.0.1:8080/",
            "normalized_url": "http://127.0.0.1:8080/",
            "status": "COMPLETED",
        },
        findings,
        output_path=tmp_path / "all_remediation_types.pdf",
    )
    text = _extract_pdf_raw_text(Path(path))

    for index, finding_type in enumerate(FindingType, 1):
        assert f"VAPT-{index:03d}" in text
        assert f"Fixture finding {finding_type.value}" in text
    assert text.count("nginx example:") >= len(FindingType)
    assert text.count("Apache example:") >= len(FindingType)
    assert text.count("Flask example:") >= len(FindingType)
    assert text.count("How to verify:") >= len(FindingType)
    assert text.count("curl -I --max-time 10") >= len(FindingType)
    assert text.count("References:") >= len(FindingType)
    assert "uuid-finding-" not in text
