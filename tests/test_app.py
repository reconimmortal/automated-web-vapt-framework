"""Integration tests for Flask application routes and REST API endpoints."""

from __future__ import annotations

import json
from unittest.mock import MagicMock
import pytest
from modules.database_manager import db_manager


class TestFlaskRoutes:
    """Test standard HTTP web and API routes."""

    def test_index_page(self, test_client):
        response = test_client.get("/")
        assert response.status_code == 200
        assert b"Web VAPT Framework" in response.data

    def test_dashboard_page(self, test_client):
        response = test_client.get("/dashboard")
        assert response.status_code == 200
        assert b"Security Posture Dashboard" in response.data

    def test_scan_page(self, test_client):
        response = test_client.get("/scan")
        assert response.status_code == 200
        assert b"Launch Security Assessment" in response.data

    def test_history_page(self, test_client):
        response = test_client.get("/history")
        assert response.status_code == 200
        assert b"Assessment Audit History" in response.data

    def test_history_offers_retest_for_completed_assessment(self, test_client, mocker):
        mocker.patch.object(db_manager, "list_assessments", return_value=[{
            "id": "completed-assessment",
            "normalized_url": "https://example.com/",
            "status": "COMPLETED",
            "risk_level": "LOW",
            "security_score": 80,
            "assessment_status": "COMPLETE",
            "assessment_coverage": 100,
            "total_findings": 1,
            "start_time": "2026-12-01T00:00:00Z",
            "report_path": None,
        }])
        mocker.patch.object(db_manager, "get_module_results", return_value=[])

        response = test_client.get("/history")

        assert response.status_code == 200
        assert b"Run retest" in response.data
        assert b"retest_of=completed-assessment" in response.data

    def test_health_api(self, test_client):
        response = test_client.get("/api/health")
        assert response.status_code == 200
        data = response.get_json()
        assert data["status"] == "healthy"
        assert data["database"] == "connected"
        assert "version" in data

    def test_validate_target_api_valid(self, test_client):
        response = test_client.post(
            "/api/target/validate",
            json={"target": "example.com", "check_dns": False},
        )
        assert response.status_code == 200
        data = response.get_json()
        assert data["is_valid"] is True
        assert data["normalized_url"] == "https://example.com/"
        assert data["hostname"] == "example.com"

    def test_validate_target_api_invalid(self, test_client):
        response = test_client.post(
            "/api/target/validate",
            json={"target": "ftp://malformed-target:99999", "check_dns": False},
        )
        assert response.status_code == 400
        data = response.get_json()
        assert data["is_valid"] is False

    def test_start_scan_api(self, test_client, mocker):
        mock_async = mocker.patch("app.run_assessment_async", return_value=None)
        response = test_client.post(
            "/scan/start",
            json={"target": "example.com", "authorized_consent": True},
            headers={"Accept": "application/json"},
        )
        assert response.status_code == 201
        data = response.get_json()
        assert data["success"] is True
        assert "assessment_id" in data
        assert data["target"] == "https://example.com/"
        mock_async.assert_called_once()

        # Retrieve the assessment via API
        scan_id = data["assessment_id"]
        get_res = test_client.get(f"/api/assessment/{scan_id}")
        assert get_res.status_code == 200
        get_data = get_res.get_json()
        assert get_data["assessment"]["id"] == scan_id

        # Retrieve status via API
        status_res = test_client.get(f"/api/assessment/{scan_id}/status")
        assert status_res.status_code == 200
        status_data = status_res.get_json()
        assert status_data["id"] == scan_id

    def test_start_scan_requires_authorization_consent(self, test_client):
        """Verify a scan is never launched without explicit authorization confirmation."""
        response = test_client.post(
            "/scan/start",
            json={"target": "example.com"},
            headers={"Accept": "application/json"},
        )
        assert response.status_code == 403
        data = response.get_json()
        assert data["success"] is False
        assert "written permission" in data["error"]

        api_res = test_client.post(
            "/api/assessments",
            json={"target": "example.com"},
        )
        assert api_res.status_code == 403

    def test_start_scan_invalid(self, test_client):
        response = test_client.post(
            "/scan/start",
            json={"target": ""},
            headers={"Accept": "application/json"},
        )
        assert response.status_code == 400

    def test_download_report_endpoint(self, test_client, mocker, tmp_path):
        mocker.patch("app.run_assessment_async", return_value=None)
        # Create an assessment first
        response = test_client.post(
            "/scan/start",
            json={"target": "example.com", "authorized_consent": True},
            headers={"Accept": "application/json"},
        )
        scan_id = response.get_json()["assessment_id"]

        dummy_pdf = tmp_path / "dummy.pdf"
        dummy_pdf.write_bytes(b"%PDF-1.4 dummy content")

        mocker.patch("modules.report_generator.generate_pdf_report", return_value=str(dummy_pdf))
        generate_report = mocker.patch("app.generate_pdf_report", return_value=str(dummy_pdf))
        db_manager.update_assessment(scan_id, report_path=str(dummy_pdf))

        rep_res = test_client.get(f"/assessment/{scan_id}/report")
        assert rep_res.status_code == 200
        assert rep_res.mimetype == "application/pdf"
        generate_report.assert_called_once()

    def test_finding_review_requires_details_and_is_persisted(self, test_client):
        target = "http://127.0.0.1:8080/"
        assessment_id = db_manager.create_assessment(target, target)
        db_manager.update_assessment(assessment_id, status="COMPLETED")
        db_manager.save_findings_batch(assessment_id, [{
            "target": target,
            "fingerprint": "review-route-fingerprint",
            "title": "Fixture observation",
            "severity": "INFO",
            "category": "Security Headers",
            "description": "Fixture-only observation.",
            "evidence": "X-Example: absent",
            "recommendation": "Review configuration.",
        }])

        missing_details = test_client.post(
            f"/assessment/{assessment_id}/finding-review",
            data={"fingerprint": "review-route-fingerprint", "decision": "FALSE_POSITIVE"},
        )
        assert missing_details.status_code == 400

        accepted = test_client.post(
            f"/assessment/{assessment_id}/finding-review",
            data={
                "fingerprint": "review-route-fingerprint",
                "decision": "ACCEPTED_RISK",
                "reviewer": "Test Reviewer",
                "note": "Accepted for this authorized fixture assessment.",
            },
        )
        assert accepted.status_code == 302
        finding = db_manager.get_findings(assessment_id)[0]
        assert finding["human_review_decision"] == "ACCEPTED_RISK"
        assert finding["human_review_reviewer"] == "Test Reviewer"

    def test_finding_review_rejects_assessments_that_are_still_running(self, test_client):
        target = "http://127.0.0.1:8080/"
        assessment_id = db_manager.create_assessment(target, target)
        response = test_client.post(
            f"/assessment/{assessment_id}/finding-review",
            data={
                "fingerprint": "not-yet-available",
                "decision": "FALSE_POSITIVE",
                "reviewer": "Test Reviewer",
                "note": "Attempt before completion.",
            },
        )
        assert response.status_code == 409

    def test_web_retest_target_mismatch_does_not_launch_scan(self, test_client, mocker):
        baseline_target = "https://baseline.example/"
        baseline_id = db_manager.create_assessment(baseline_target, baseline_target)
        db_manager.update_assessment(baseline_id, status="COMPLETED")
        run_scan = mocker.patch("app.run_assessment_async")

        response = test_client.post(
            "/scan/start",
            json={
                "target": "https://different.example/",
                "retest_of": baseline_id,
                "authorized_consent": True,
            },
            headers={"Accept": "application/json"},
        )

        assert response.status_code == 400
        assert "same normalized target" in response.get_data(as_text=True)
        run_scan.assert_not_called()

    def test_api_stats_endpoint(self, test_client):
        response = test_client.get("/api/stats")
        assert response.status_code == 200
        data = response.get_json()
        assert data["success"] is True
        assert "stats" in data

    def test_delete_and_rerun_assessment(self, test_client, mocker):
        mock_async = mocker.patch("app.run_assessment_async", return_value=None)
        # Create scan
        response = test_client.post(
            "/scan/start",
            json={"target": "example.com", "authorized_consent": True},
            headers={"Accept": "application/json"},
        )
        scan_id = response.get_json()["assessment_id"]
        mock_async.assert_called_once()

        # Rerun
        rerun_res = test_client.post(
            f"/assessment/{scan_id}/rerun",
            headers={"Accept": "application/json"},
        )
        assert rerun_res.status_code == 201
        new_id = rerun_res.get_json()["new_assessment_id"]
        assert new_id != scan_id

        # Delete
        del_res = test_client.post(
            f"/assessment/{scan_id}/delete",
            headers={"Accept": "application/json"},
        )
        assert del_res.status_code == 200
        assert del_res.get_json()["success"] is True

    def test_security_headers_present(self, test_client):
        response = test_client.get("/")
        assert response.headers.get("X-Content-Type-Options") == "nosniff"
        assert response.headers.get("X-Frame-Options") == "DENY"
        assert "Content-Security-Policy" in response.headers
