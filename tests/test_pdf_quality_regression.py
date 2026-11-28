"""Comprehensive Regression Test Suite for PDF Quality, Accuracy, and Production Readiness.

Tests all 17 critical acceptance criteria for false-positive reduction, taxonomy accuracy,
failure handling, scope attribution, and report count consistency.
"""

from unittest.mock import MagicMock
import pytest
from core.models import (
    FindingScope,
    FindingStatus,
    FindingType,
    HeaderStatus,
    Severity,
)
from core.normalizer import normalize_and_validate_finding, resolve_finding_impact
from core.risk_engine import calculate_risk_profile, compute_finding_summary
from modules.email_security import audit_dmarc_record, audit_spf_record
from modules.headers_cookies import audit_headers, run_headers_and_cookies_audit
from modules.http_methods import audit_http_methods
from modules.port_scanner import scan_ports
from modules.waf_detector import run_waf_detection


# 1. WAF Classification
def test_waf_classification_when_not_detected(mocker):
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "Apache"}
    mock_resp.cookies.get_dict.return_value = {}
    mock_resp.text = "<html><body>Apache Site</body></html>"
    mock_resp.status_code = 200

    mocker.patch("modules.waf_detector.safe_request", return_value=mock_resp)

    res = run_waf_detection("https://example.com")
    assert res["success"] is True
    waf_finding = next(f for f in res["findings"] if "No WAF signature observed" in f["title"])
    assert waf_finding["classification"] == FindingType.OBSERVATION.value
    assert waf_finding["verification_status"] == FindingStatus.OBSERVED.value
    assert waf_finding["severity"] == Severity.INFO.value
    assert waf_finding["cvss"] == 0.0
    assert waf_finding["confidence"] == "LOW"
    assert "not evidence that a WAF is absent" in waf_finding["description"]


# 2. WAF Risk Treatment
def test_waf_risk_treatment():
    waf_finding = {
        "title": "No WAF signature observed (not conclusive)",
        "severity": Severity.INFO.value,
        "classification": FindingType.OBSERVATION.value,
        "verification_status": FindingStatus.OBSERVED.value,
        "status": FindingStatus.OBSERVED.value,
        "category": "Network Security",
        "evidence": "No recognized signature in baseline response headers.",
        "validated": True,
    }
    profile = calculate_risk_profile([waf_finding])
    assert profile["low_count"] == 0
    assert profile["info_count"] == 1
    assert profile["critical_count"] == 0
    assert profile["high_count"] == 0
    assert profile["security_score"] is None


# 3. Generic Impact Replacement
def test_generic_impact_replacement():
    titles_to_test = [
        ("IP Reputation Clean (Zero Blocklist Matches)", "Threat Intelligence", FindingType.INFORMATIONAL.value),
        ("Security.txt Contact Policy Discovered", "Content & Directory Discovery", FindingType.INFORMATIONAL.value),
        ("Network Port Discovery: 4 Open Ports Identified", "Network Security", FindingType.INFORMATIONAL.value),
        ("Missing HTTP Strict Transport Security (HSTS) Header", "Security Headers", FindingType.MISCONFIGURATION.value),
        ("Missing Content Security Policy (CSP) Header", "Security Headers", FindingType.MISCONFIGURATION.value),
        ("Missing or Insecure Referrer-Policy Header", "Security Headers", FindingType.MISCONFIGURATION.value),
        ("Interactive API Documentation Interface Discovered (/api-docs)", "Content & Directory Discovery", FindingType.INFORMATIONAL.value),
        ("Missing SPF (Sender Policy Framework) DNS Record", "Security Misconfiguration", FindingType.MISCONFIGURATION.value),
        ("Missing DMARC (Domain-based Message Authentication) Record", "Security Misconfiguration", FindingType.MISCONFIGURATION.value),
        ("No Web Application Firewall (WAF) Protection Detected", "Network Security", FindingType.SECURITY_CONTROL_GAP.value),
    ]

    for title, cat, ftype in titles_to_test:
        impact = resolve_finding_impact(title, cat, ftype)
        assert impact != "Potential security compromise or information disclosure."
        assert len(impact) > 20

    # Ensure normalizer applies resolved impact
    norm = normalize_and_validate_finding({
        "title": "Missing HTTP Strict Transport Security (HSTS) Header",
        "category": "Security Headers",
        "severity": "MEDIUM",
        "evidence": "Header not present",
    })
    assert "Without HSTS, browsers may remain susceptible" in norm["impact"]


# 4. Open Port Classification
def test_open_port_classification(mocker):
    mocker.patch("modules.port_scanner.probe_single_port", side_effect=lambda host, p, to: {
        "port": p,
        "state": "OPEN",
        "service": "HTTP (Web Server)",
        "banner": "Apache",
    } if p in (80, 443) else None)

    open_ports, findings = scan_ports("example.com", ports=[80, 443])
    assert len(open_ports) == 2
    port_finding = next(f for f in findings if "Network Port Discovery" in f["title"])
    assert port_finding["classification"] == FindingType.INFORMATIONAL.value
    assert port_finding["verification_status"] == FindingStatus.CONFIRMED.value
    assert port_finding["severity"] == Severity.INFO.value
    assert port_finding["cvss"] == 0.0
    assert "attack surface" in port_finding["impact"].lower()


# 5. HTTP 503 Handling
def test_http_503_response_handling(mocker):
    mock_resp = MagicMock()
    mock_resp.status_code = 503
    mock_resp.headers = {}
    mock_resp.cookies.get_dict.return_value = {}
    mock_resp.text = "Service Unavailable"

    mocker.patch("modules.headers_cookies.safe_request", return_value=mock_resp)

    res = run_headers_and_cookies_audit("https://example.com")
    assert res["success"] is False
    assert len(res["findings"]) == 0
    assert any("UNVERIFIED" in str(v) for v in res["data"]["headers"].values())


# 6. HTTP Timeout Handling
def test_http_timeout_handling(mocker):
    mocker.patch("modules.headers_cookies.safe_request", return_value=None)

    res = run_headers_and_cookies_audit("https://example.com")
    assert res["success"] is False
    assert len(res["findings"]) == 0
    assert len(res["errors"]) > 0


# 7. DNS Failure Handling
def test_dns_failure_handling():
    finding = normalize_and_validate_finding({
        "title": "DNS Resolution Failed for Host",
        "category": "Reconnaissance",
        "severity": "HIGH",
        "evidence": "DNS failure timeout",
    })
    assert finding["classification"] == FindingType.INCONCLUSIVE.value
    assert finding["verification_status"] == FindingStatus.INCONCLUSIVE.value
    assert finding["severity"] == Severity.INFO.value
    assert finding["validated"] is False


# 8. TLS Failure Handling
def test_tls_failure_handling():
    finding = normalize_and_validate_finding({
        "title": "SSL Handshake Error on Port 443",
        "category": "SSL/TLS Configuration",
        "severity": "HIGH",
        "evidence": "TLS handshake failure: Connection reset",
    })
    assert finding["classification"] == FindingType.INCONCLUSIVE.value
    assert finding["verification_status"] == FindingStatus.INCONCLUSIVE.value
    assert finding["severity"] == Severity.INFO.value


# 9. Missing Security Header Verification
def test_missing_security_headers_on_valid_response():
    headers = {"Server": "Apache"}
    hdr_status, findings = audit_headers(headers, is_https=True)
    assert hdr_status["Strict-Transport-Security"]["status"] == HeaderStatus.MISSING.value
    assert hdr_status["Content-Security-Policy"]["status"] == HeaderStatus.MISSING.value
    assert any(f["title"] == "Missing HTTP Strict Transport Security (HSTS) Header" for f in findings)


# 10. Unavailable HTTP Response Handling (Plain HTTP HSTS)
def test_hsts_not_applicable_on_plain_http():
    headers = {"Server": "Apache"}
    hdr_status, findings = audit_headers(headers, is_https=False)
    assert hdr_status["Strict-Transport-Security"]["status"] == HeaderStatus.NOT_APPLICABLE.value
    assert not any("HSTS" in f["title"] for f in findings)


# 11. SPF Subdomain Scope
def test_spf_subdomain_scope_evaluation(mocker):
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = Exception("NXDOMAIN")

    spf_rec, findings = audit_spf_record("demo.owasp-juice.shop", "owasp-juice.shop", mock_resolver)
    assert spf_rec is None
    assert len(findings) == 1
    f = findings[0]
    assert f["title"] == "Missing SPF (Sender Policy Framework) DNS Record"
    assert f["scope"] == FindingScope.PARENT_DOMAIN.value
    assert "Absence of an SPF policy" in f["impact"]


# 12. DMARC Subdomain Scope
def test_dmarc_subdomain_scope_evaluation(mocker):
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = Exception("NXDOMAIN")

    dmarc_rec, findings = audit_dmarc_record("demo.owasp-juice.shop", "owasp-juice.shop", mock_resolver)
    assert dmarc_rec is None
    assert len(findings) == 1
    f = findings[0]
    assert f["title"] == "Missing DMARC (Domain-based Message Authentication) Record"
    assert f["scope"] == FindingScope.PARENT_DOMAIN.value
    assert "Absence of DMARC reduces" in f["impact"]


# 13. HTTP Method Read-Only Behavior
def test_http_method_audit_never_sends_state_changing_verbs(mocker):
    observed_methods = []

    def mock_safe(method, url, **kwargs):
        observed_methods.append(method)
        response = MagicMock()
        response.status_code = 200
        response.text = ""
        response.headers = {"Allow": "GET, PUT, DELETE"} if method == "OPTIONS" else {}
        return response

    mocker.patch("modules.http_methods.safe_request", side_effect=mock_safe)
    _, findings = audit_http_methods("http://127.0.0.1:8000", session=MagicMock())
    assert set(observed_methods) <= {"OPTIONS", "GET", "HEAD", "TRACE"}
    assert any("Advertised" in finding["title"] for finding in findings)


# 14. Finding Deduplication
def test_finding_deduplication():
    f1 = {
        "title": "Missing Content Security Policy (CSP) Header",
        "category": "Security Headers",
        "target": "https://example.com/",
        "affected_component": "",
        "severity": "MEDIUM",
    }
    f2 = dict(f1)
    norm1 = normalize_and_validate_finding(f1)
    norm2 = normalize_and_validate_finding(f2)
    profile = calculate_risk_profile([norm1, norm2])
    assert profile["total_findings"] == 1


# 15. Risk Score Determinism
def test_risk_score_determinism():
    findings = [
        normalize_and_validate_finding({
            "title": "Missing HSTS Header",
            "category": "Security Headers",
            "severity": "MEDIUM",
            "evidence": "Missing",
        }),
        normalize_and_validate_finding({
            "title": "Missing CSP Header",
            "category": "Security Headers",
            "severity": "MEDIUM",
            "evidence": "Missing",
        }),
        normalize_and_validate_finding({
            "title": "Missing SPF Record",
            "category": "Security Misconfiguration",
            "severity": "MEDIUM",
            "evidence": "Missing",
        }),
        normalize_and_validate_finding({
            "title": "Missing DMARC Record",
            "category": "Security Misconfiguration",
            "severity": "MEDIUM",
            "evidence": "Missing",
        }),
        normalize_and_validate_finding({
            "title": "Missing Referrer-Policy",
            "category": "Security Headers",
            "severity": "LOW",
            "evidence": "Missing",
        }),
        normalize_and_validate_finding({
            "title": "No Web Application Firewall (WAF) Protection Detected",
            "category": "Network Security",
            "severity": "INFO",
            "finding_type": FindingType.SECURITY_CONTROL_GAP.value,
            "status": FindingStatus.OBSERVED.value,
            "evidence": "No headers",
        }),
    ]
    p1 = calculate_risk_profile(findings)
    p2 = calculate_risk_profile(findings)
    assert p1["security_score"] is None
    assert p1["risk_score"] == 17.0
    assert p1["medium_count"] == 4
    assert p1["low_count"] == 1
    assert p1["security_score"] == p2["security_score"]


# 16. Executive Count Consistency
def test_executive_count_consistency():
    findings = [
        {"title": "F1", "severity": "MEDIUM", "status": "CONFIRMED"},
        {"title": "F2", "severity": "MEDIUM", "status": "CONFIRMED"},
        {"title": "F3", "severity": "LOW", "status": "CONFIRMED"},
        {"title": "F4", "severity": "INFO", "status": "CONFIRMED"},
        {"title": "F5", "severity": "INFO", "status": "INCONCLUSIVE", "finding_type": "INCONCLUSIVE"},
    ]
    summary = compute_finding_summary(findings)
    assert summary.total_findings == 5
    assert summary.confirmed_count == 4
    assert summary.inconclusive_count == 1
    assert summary.medium_count == 2
    assert summary.low_count == 1
    assert summary.info_count == 1
    assert summary.critical_count == 0
    assert summary.high_count == 0


# 17. Dashboard / PDF Metric Alignment
def test_dashboard_pdf_metric_alignment():
    findings = [
        {"title": "M1", "severity": "MEDIUM", "status": "CONFIRMED"},
        {"title": "M2", "severity": "MEDIUM", "status": "CONFIRMED"},
        {"title": "M3", "severity": "MEDIUM", "status": "CONFIRMED"},
        {"title": "M4", "severity": "MEDIUM", "status": "CONFIRMED"},
        {"title": "L1", "severity": "LOW", "status": "CONFIRMED"},
        {"title": "L2", "severity": "LOW", "status": "CONFIRMED"},
        {"title": "I1", "severity": "INFO", "status": "CONFIRMED"},
        {"title": "I2", "severity": "INFO", "status": "CONFIRMED"},
        {"title": "I3", "severity": "INFO", "status": "CONFIRMED"},
        {"title": "I4", "severity": "INFO", "status": "CONFIRMED"},
        {"title": "INC1", "severity": "INFO", "status": "INCONCLUSIVE", "finding_type": "INCONCLUSIVE"},
    ]
    summary = compute_finding_summary(findings)
    profile = calculate_risk_profile(findings)

    assert summary.confirmed_count == profile["in_scope_count"] == 10
    assert summary.inconclusive_count == profile["inconclusive_count"] == 1
    assert summary.medium_count == profile["medium_count"] == 4
    assert summary.low_count == profile["low_count"] == 2
    assert summary.info_count == profile["info_count"] == 4
    assert profile["security_score"] is None
