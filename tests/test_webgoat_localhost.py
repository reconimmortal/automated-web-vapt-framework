"""Unit tests for WebGoat localhost scan connectivity, path preservation, and contextual auditing."""

from unittest.mock import MagicMock, patch
import requests
import pytest

from core.models import ModuleStatus, Severity
from core.risk_engine import calculate_risk_profile
from core.validators import build_target_url, normalize_target
from modules.api_auditor import run_api_security_audit
from modules.cms_auditor import run_cms_audit
from modules.common import diagnose_request_exception
from modules.content_discovery import run_content_discovery
from modules.port_scanner import scan_ports
from modules.ssl_checker import run_ssl_audit
from modules.threat_intel import run_threat_intelligence
from modules.vuln_prober import run_vulnerability_probe


class TestTargetNormalizationAndUrlBuilding:
    def test_normalize_target_preserves_port_and_path(self):
        target = "http://localhost:8080/WebGoat/"
        normalized = normalize_target(target)
        assert normalized == "http://localhost:8080/WebGoat/"

    def test_build_target_url_preserves_webgoat_prefix(self):
        base = "http://localhost:8080/WebGoat/"
        assert build_target_url(base, "/graphql") == "http://localhost:8080/WebGoat/graphql"
        assert build_target_url(base, "robots.txt") == "http://localhost:8080/WebGoat/robots.txt"
        assert build_target_url(base, "/.env") == "http://localhost:8080/WebGoat/.env"
        assert build_target_url(base, "swagger-ui.html") == "http://localhost:8080/WebGoat/swagger-ui.html"

    def test_build_target_url_with_root_target(self):
        base = "https://example.com"
        assert build_target_url(base, "/api/v1") == "https://example.com/api/v1"
        assert build_target_url(base, "health") == "https://example.com/health"


class TestDiagnosticsHelper:
    def test_connection_refused_diagnostic(self):
        exc = requests.exceptions.ConnectionError("Failed to establish a new connection: [WinError 10061] No connection could be made because the target machine actively refused it")
        msg = diagnose_request_exception(exc, "http://localhost:8080/WebGoat/")
        assert "actively refused" in msg.lower() or "rejected" in msg.lower() or "connection refused" in msg.lower()
        assert "8080" in msg

    def test_timeout_diagnostic(self):
        exc = requests.exceptions.ConnectTimeout("Connection timed out")
        msg = diagnose_request_exception(exc, "http://localhost:8080/WebGoat/")
        assert "timed out" in msg.lower()
        assert "8080" in msg

    def test_tls_diagnostic(self):
        exc = requests.exceptions.SSLError("SSL: WRONG_VERSION_NUMBER")
        msg = diagnose_request_exception(exc, "https://localhost:8080/")
        assert "tls" in msg.lower() or "ssl" in msg.lower()


class TestSSLCheckerLocalhostHttp:
    def test_ssl_checker_marks_http_localhost_as_not_applicable(self):
        res = run_ssl_audit("http://localhost:8080/WebGoat/")
        assert res["status"] == ModuleStatus.NOT_APPLICABLE.value
        assert res["success"] is True
        assert res["data"].get("ssl_evaluated") is False
        # Must not report HIGH Plaintext HTTP vulnerability for local testing
        high_vulns = [f for f in res["findings"] if f.get("severity") == Severity.HIGH.value]
        assert len(high_vulns) == 0


class TestPortScannerContextualWording:
    def test_smb_port_445_on_localhost_uses_local_attack_surface_wording(self, mocker):
        mocker.patch(
            "modules.port_scanner.probe_single_port",
            side_effect=lambda h, p, t: {"port": p, "state": "OPEN", "service": "Microsoft SMB (File Sharing)"} if p == 445 else None
        )
        ports, findings = scan_ports("localhost", ports=[445])
        smb_findings = [f for f in findings if "SMB" in f.get("title", "")]
        assert len(smb_findings) == 1
        desc = smb_findings[0]["description"]
        assert "The service is reachable from the scanner's local environment and increases the local attack surface." in desc
        assert "exposed over the Internet" not in desc

    def test_smb_port_445_on_public_ip_uses_internet_wording(self, mocker):
        mocker.patch(
            "modules.port_scanner.probe_single_port",
            side_effect=lambda h, p, t: {"port": p, "state": "OPEN", "service": "Microsoft SMB (File Sharing)"} if p == 445 else None
        )
        ports, findings = scan_ports("93.184.216.34", ports=[445])
        smb_findings = [f for f in findings if "SMB" in f.get("title", "")]
        assert len(smb_findings) == 1
        desc = smb_findings[0]["description"]
        assert "SMB file sharing services exposed over the Internet" in desc


class TestThreatIntelLocalContext:
    def test_threat_intel_on_localhost_sets_local_context(self, mocker):
        mocker.patch("socket.gethostbyname", return_value="127.0.0.1")
        mocker.patch("modules.threat_intel.reverse_dns_lookup", return_value="localhost")

        res = run_threat_intelligence("http://localhost:8080/WebGoat/")
        assert res["success"] is True
        assert res["data"]["hosting_provider"] == "Local Loopback / Private Network"
        assert res["data"]["provider_status"] == "LOCAL_CONTEXT"
        # Must not report "Clean against 4 feeds"
        clean_findings = [f for f in res["findings"] if "Zero Blocklist Matches" in f.get("title", "")]
        assert len(clean_findings) == 0
        # Must report local context notice
        local_findings = [f for f in res["findings"] if "Local / Private Target Address" in f.get("title", "")]
        assert len(local_findings) == 1


class TestRiskEngineCoverageCalculation:
    def test_coverage_excludes_not_applicable_modules(self):
        module_results = [
            {"module_name": "Recon", "status": "SUCCESS", "errors": []},
            {"module_name": "Port Scanner", "status": "SUCCESS", "errors": []},
            {"module_name": "SSL Checker", "status": "NOT_APPLICABLE", "errors": []},
        ]
        profile = calculate_risk_profile(findings=[], module_results=module_results)
        # 2 applicable modules, both successful -> 100.0%
        assert profile["assessment_coverage"] == 100.0
        assert profile["assessment_status"] == "COMPLETE"
        assert profile["security_score"] is None

    def test_coverage_reflects_failed_modules_accurately(self):
        module_results = [
            {"module_name": "Recon", "status": "FAILED", "errors": ["Connection refused"]},
            {"module_name": "Port Scanner", "status": "SUCCESS", "errors": []},
            {"module_name": "SSL Checker", "status": "NOT_APPLICABLE", "errors": []},
        ]
        profile = calculate_risk_profile(findings=[], module_results=module_results)
        # 2 applicable modules, 1 successful, 1 failed -> 50.0%
        assert profile["assessment_coverage"] == 50.0
        assert profile["assessment_status"] == "PARTIAL"


class TestModuleReachabilityFailures:
    def test_content_discovery_fails_when_target_unreachable(self, mocker):
        mocker.patch("modules.content_discovery.safe_request", return_value=None)
        res = run_content_discovery("http://localhost:8080/WebGoat/")
        assert res["status"] == "FAILED"
        assert res["success"] is False
        assert len(res["errors"]) > 0

    def test_api_auditor_fails_when_target_unreachable(self, mocker):
        mocker.patch("modules.api_auditor.safe_request", return_value=None)
        res = run_api_security_audit("http://localhost:8080/WebGoat/")
        assert res["status"] == "FAILED"
        assert res["success"] is False
        assert len(res["errors"]) > 0

    def test_cms_auditor_fails_when_target_unreachable(self, mocker):
        mocker.patch("modules.cms_auditor.safe_request", return_value=None)
        res = run_cms_audit("http://localhost:8080/WebGoat/")
        assert res["status"] == "FAILED"
        assert res["success"] is False
        assert len(res["errors"]) > 0

    def test_vuln_prober_fails_when_target_unreachable(self, mocker):
        mocker.patch("modules.vuln_prober.safe_request", return_value=None)
        res = run_vulnerability_probe("http://localhost:8080/WebGoat/")
        assert res["status"] == "FAILED"
        assert res["success"] is False
        assert len(res["errors"]) > 0
