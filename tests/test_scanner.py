"""Unit tests for Assessment Pipeline Orchestrator."""

from unittest.mock import MagicMock
import time
import pytest
from core.scan_plan import MODULE_ORDER
from modules.database_manager import db_manager
from modules.scanner import execute_pipeline, run_assessment_async


def test_execute_pipeline(mocker, tmp_path):
    # Mock all submodules so test runs fast and offline
    mocker.patch("modules.scanner.run_reconnaissance", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_waf_detection", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_subdomain_enumeration", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_threat_intelligence", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_email_security_audit", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_vdp_audit", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_ssl_audit", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch(
        "modules.scanner.run_headers_and_cookies_audit",
        return_value={
            "success": True,
            "data": {},
            "findings": [
                {
                    "title": "Missing HSTS",
                    "severity": "MEDIUM",
                    "category": "Security Headers",
                    "description": "HSTS is missing.",
                    "evidence": "No header",
                    "recommendation": "Add HSTS",
                }
            ],
            "errors": [],
            "execution_time_seconds": 0.1,
        },
    )
    mocker.patch("modules.scanner.run_http_methods_audit", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_port_scan", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_content_discovery", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_api_security_audit", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_cms_audit", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_sri_audit", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_js_analysis", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.run_vulnerability_probe", return_value={"success": True, "data": {}, "findings": [], "errors": [], "execution_time_seconds": 0.1})
    mocker.patch("modules.scanner.generate_pdf_report", return_value=str(tmp_path / "report.pdf"))
    mocker.patch("modules.scanner.check_target_connectivity", return_value=(True, None))

    scan_id = db_manager.create_assessment("https://example.com", "https://example.com/")

    result = execute_pipeline(
        scan_id,
        "https://example.com/",
        options={"authorized_consent": True},
    )
    assert result["status"] == "COMPLETED"
    assert result["risk_level"] == "MEDIUM"
    assert result["total_findings"] == 1

    # Verify DB state
    db_record = db_manager.get_assessment(scan_id)
    assert db_record["status"] == "COMPLETED"
    assert db_record["medium_count"] == 1
    module_names = [item["module_name"] for item in db_manager.get_module_results(scan_id)]
    assert module_names == sorted(module_names, key=MODULE_ORDER.index)


def test_module_timeout_does_not_skip_later_modules(mocker, tmp_path):
    def success(*args, **kwargs):
        return {"success": True, "data": {}, "findings": [], "errors": []}

    def slow_headers(*args, **kwargs):
        time.sleep(0.15)
        return success()

    mocker.patch("modules.scanner.MODULE_TIMEOUT_SECONDS", {
        **__import__("modules.scanner", fromlist=["MODULE_TIMEOUT_SECONDS"]).MODULE_TIMEOUT_SECONDS,
        "Security Headers & Cookies": 0.02,
    })
    mocker.patch("modules.scanner.run_headers_and_cookies_audit", side_effect=slow_headers)
    mocker.patch("modules.scanner.run_ssl_audit", side_effect=success)
    mocker.patch("modules.scanner.run_http_methods_audit", side_effect=success)
    mocker.patch("modules.scanner.run_api_security_audit", side_effect=success)
    mocker.patch("modules.scanner.run_vulnerability_probe", side_effect=success)
    mocker.patch("modules.scanner.run_reconnaissance", side_effect=success)
    mocker.patch("modules.scanner.run_waf_detection", side_effect=success)
    mocker.patch("modules.scanner.generate_pdf_report", return_value=str(tmp_path / "report.pdf"))
    mocker.patch("modules.scanner.check_target_connectivity", return_value=(True, None))

    scan_id = db_manager.create_assessment("https://example.com", "https://example.com/")
    result = execute_pipeline(
        scan_id,
        "https://example.com/",
        options={
            "authorized_consent": True,
            "profile": "QUICK",
            "preflight": True,
            "max_duration": 5,
            "port_scan": False,
        },
    )

    assert result["status"] == "COMPLETED"
    module_results = db_manager.get_module_results(scan_id)
    status_by_name = {item["module_name"]: item["status"] for item in module_results}
    assert status_by_name["Security Headers & Cookies"] == "TIMED OUT"
    assert status_by_name["SSL/TLS Configuration"] == "SUCCESS"
    assert status_by_name["WAF & Perimeter Defense"] == "SUCCESS"
