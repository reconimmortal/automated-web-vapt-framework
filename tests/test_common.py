from __future__ import annotations

import logging
from unittest.mock import Mock
from modules.common import (
    Category,
    Confidence,
    Finding,
    FindingScope,
    FindingStatus,
    FindingType,
    ModuleResult,
    Severity,
    create_finding,
    create_module_result,
    create_safe_session,
    get_logger,
    normalize_and_validate_finding,
    setup_logger,
)
from core.owasp import OWASP_2025_CATEGORIES, map_finding_to_owasp


class TestFindingSchema:
    """Test Finding data structure and factory."""

    def test_exact_owasp_2025_categories_and_finding_mappings(self):
        expected_categories = {
            "A01": "Broken Access Control",
            "A02": "Security Misconfiguration",
            "A03": "Software Supply Chain Failures",
            "A04": "Cryptographic Failures",
            "A05": "Injection",
            "A06": "Insecure Design",
            "A07": "Authentication Failures",
            "A08": "Software or Data Integrity Failures",
            "A09": "Security Logging & Alerting Failures",
            "A10": "Mishandling of Exceptional Conditions",
        }
        assert OWASP_2025_CATEGORIES == expected_categories

        mapping_cases = {
            "IDOR access control bypass": "A01",
            "Missing SPF DNS record": "A02",
            "Known Vulnerability CVE-2026-1234 in component": "A03",
            "Unencrypted HTTP scheme in use": "A04",
            "SQL injection": "A05",
            "Insecure business logic": "A06",
            "WordPress user enumeration": "A07",
            "Third-party JavaScript without SRI integrity": "A08",
            "Insufficient security audit logging": "A09",
            "Unhandled stack trace failure": "A10",
        }
        for finding, expected_id in mapping_cases.items():
            category_id, category_name = map_finding_to_owasp(finding)
            assert category_id == expected_id
            assert category_name == expected_categories[expected_id]

    def test_create_finding_valid(self):
        finding = create_finding(
            title="Missing Content-Security-Policy",
            severity="HIGH",
            category=Category.SECURITY_HEADERS.value,
            description="The application does not enforce CSP.",
            evidence="CSP header missing in HTTP response.",
            recommendation="Implement a strict CSP header.",
            owasp="A02:2025-Security Misconfiguration",
            cwe="CWE-693",
            cvss=7.5,
            confidence="HIGH",
            impact="Increases risk of Cross-Site Scripting.",
        )

        assert finding["title"] == "Missing Content-Security-Policy"
        assert finding["severity"] == "HIGH"
        assert finding["category"] == "Security Headers"
        assert finding["owasp"] == "A02:2025 Security Misconfiguration"
        assert finding["cwe"] == "CWE-693"
        assert finding["cvss"] == 7.5
        assert finding["confidence"] == "HIGH"
        assert finding["status"] == "CONFIRMED"
        assert finding["finding_type"] == "MISCONFIGURATION"
        assert finding["scope"] == "TARGET_DOMAIN"
        assert finding["validated"] is True

    def test_create_finding_severity_fallback(self):
        finding = create_finding(
            title="Unknown Issue",
            severity="SUPER_CRITICAL_INVALID",
            category="General",
            description="Desc",
            evidence="Ev",
            recommendation="Rec",
        )
        assert finding["severity"] == "INFO"

    def test_create_finding_uses_2025_taxonomy_metadata(self):
        category_id, category_name = map_finding_to_owasp("Weak TLS cipher")
        finding = create_finding(
            title="Weak TLS cipher",
            severity="MEDIUM",
            category=Category.SSL_TLS.value,
            description="A weak cipher was negotiated.",
            evidence="TLS cipher: example",
            recommendation="Disable weak ciphers.",
        )
        assert category_id in OWASP_2025_CATEGORIES
        assert finding["owasp_id"] == category_id
        assert finding["owasp_name"] == category_name
        assert finding["owasp_version"] == "2025"

    def test_finding_without_evidence_is_informational(self):
        finding = create_finding(
            title="Missing security header",
            severity="HIGH",
            category=Category.SECURITY_HEADERS.value,
            description="Header might be missing.",
            evidence="",
            recommendation="Check configuration.",
        )
        assert finding["severity"] == "INFO"
        assert finding["confidence_level"] == "Informational"

    def test_finding_dataclass_roundtrip(self):
        original = Finding(
            title="Test Finding",
            severity=Severity.MEDIUM.value,
            category=Category.SSL_TLS.value,
            description="Weak cipher detected.",
            evidence="TLS_RSA_WITH_AES_128_CBC_SHA",
            recommendation="Disable CBC ciphers.",
            owasp="A04:2025-Cryptographic Failures",
        )
        as_dict = original.to_dict()
        reconstructed = Finding.from_dict(as_dict)
        assert reconstructed.title == original.title
        assert reconstructed.severity == "MEDIUM"
        assert reconstructed.category == "SSL/TLS Configuration"
        assert reconstructed.finding_type == "VULNERABILITY"
        assert reconstructed.status == "CONFIRMED"


class TestFindingNormalization:
    """Test central finding normalization and evidence validation."""

    def test_scanner_error_never_becomes_high_or_critical(self):
        raw_error_finding = {
            "title": "Connection Timed Out During Scanning",
            "severity": "HIGH",
            "category": "Network Security",
            "description": "Port scan connection timed out on target.",
            "evidence": "Socket timeout after 5.0 seconds.",
            "recommendation": "Check connectivity.",
        }
        normalized = normalize_and_validate_finding(raw_error_finding)
        assert normalized["severity"] == "INFO"
        assert normalized["finding_type"] == "INCONCLUSIVE"
        assert normalized["status"] == "INCONCLUSIVE"
        assert normalized["confidence"] == "LOW"
        assert normalized["validated"] is False

    def test_http_200_alone_not_confirmed_file_upload(self):
        raw_put_finding = {
            "title": "Arbitrary File Upload via HTTP PUT",
            "severity": "CRITICAL",
            "category": "HTTP Method Security",
            "description": "PUT method returned 200 OK.",
            "evidence": "PUT https://example.com/test.txt returned HTTP status 200",
            "recommendation": "Disable PUT method.",
        }
        normalized = normalize_and_validate_finding(raw_put_finding)
        assert normalized["severity"] == "INFO"
        assert normalized["finding_type"] == "INCONCLUSIVE"
        assert normalized["status"] == "INCONCLUSIVE"
        assert normalized["confidence"] == "LOW"
        assert normalized["validated"] is False

    def test_verified_file_upload_with_readback_confirmed(self):
        raw_put_verified = {
            "title": "Unauthenticated Arbitrary File Upload via HTTP PUT",
            "severity": "CRITICAL",
            "category": "HTTP Method Security",
            "description": "PUT method uploaded probe file successfully.",
            "evidence": "PUT https://example.com/probe.txt returned HTTP 201, verified via subsequent GET request containing probe payload.",
            "recommendation": "Disable PUT method.",
        }
        normalized = normalize_and_validate_finding(raw_put_verified)
        assert normalized["severity"] == "CRITICAL"
        assert normalized["finding_type"] == "VULNERABILITY"
        assert normalized["status"] == "CONFIRMED"
        assert normalized["confidence"] == "HIGH"
        assert normalized["validated"] is True

    def test_missing_evidence_reduces_confidence(self):
        finding_no_evidence = {
            "title": "Missing Security Header",
            "severity": "MEDIUM",
            "category": "Security Headers",
            "description": "Missing header.",
            "evidence": "",
            "recommendation": "Add header.",
        }
        normalized = normalize_and_validate_finding(finding_no_evidence)
        assert normalized["confidence"] == "LOW"
        assert normalized["status"] == "UNVERIFIED"
        assert normalized["severity"] == "INFO"
        assert normalized["confidence_level"] == "Informational"
        assert normalized["validated"] is False

    def test_out_of_scope_platform_finding(self):
        platform_finding = {
            "title": "Missing DMARC Record on Platform Domain",
            "severity": "MEDIUM",
            "category": "Security Misconfiguration",
            "description": "Parent platform domain lacks DMARC.",
            "evidence": "TXT record missing on appspot.com",
            "recommendation": "N/A",
            "scope": "PLATFORM_DOMAIN",
        }
        normalized = normalize_and_validate_finding(platform_finding)
        assert normalized["status"] == "OUT_OF_SCOPE"
        assert normalized["finding_type"] == "OBSERVATION"


class TestModuleResultSchema:
    """Test ModuleResult schema and factory."""

    def test_create_module_result(self):
        result = create_module_result(
            module_name="reconnaissance",
            target="https://example.com/",
            success=True,
            data={"server": "nginx", "status_code": 200},
            findings=[],
            errors=[],
            execution_time_seconds=1.234,
        )

        assert result["success"] is True
        assert result["module_name"] == "reconnaissance"
        assert result["target"] == "https://example.com/"
        assert result["data"]["server"] == "nginx"
        assert result["execution_time_seconds"] == 1.234
        assert isinstance(result["findings"], list)
        assert isinstance(result["errors"], list)


class TestLoggerAndSession:
    """Test logger initialization and safe HTTP session factory."""

    def test_setup_logger(self):
        logger = setup_logger("test_unit_logger")
        assert isinstance(logger, logging.Logger)
        assert logger.name == "test_unit_logger"

        # Cached retrieval
        logger2 = get_logger("test_unit_logger")
        assert logger is logger2

    def test_create_safe_session(self):
        session = create_safe_session(custom_headers={"X-Test": "123"})
        assert "User-Agent" in session.headers
        assert session.headers["X-Test"] == "123"
        assert session.verify is True

    def test_safe_request_never_follows_redirects(self):
        session = Mock(vapt_stop_event=None)
        session.request.return_value = object()

        from modules.common import safe_request

        safe_request("GET", "http://127.0.0.1/", session=session, allow_redirects=True)

        assert session.request.call_args.kwargs["allow_redirects"] is False
