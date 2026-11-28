"""Unit tests for database models and DatabaseManager operations."""

from __future__ import annotations

import pytest
from modules.common import create_finding
from modules.database_manager import DatabaseManager


class TestDatabaseManager:
    """Test SQLite database persistence operations."""

    def test_create_and_get_assessment(self, test_db_manager: DatabaseManager):
        scan_id = test_db_manager.create_assessment(
            target="https://example.com",
            normalized_url="https://example.com/",
            options={"port_scan": True},
        )
        assert scan_id is not None

        record = test_db_manager.get_assessment(scan_id)
        assert record is not None
        assert record["id"] == scan_id
        assert record["target"] == "https://example.com"
        assert record["normalized_url"] == "https://example.com/"
        assert record["status"] == "PENDING"
        assert record["options"]["port_scan"] is True

    def test_update_assessment(self, test_db_manager: DatabaseManager):
        scan_id = test_db_manager.create_assessment(
            target="example.com",
            normalized_url="https://example.com/",
        )

        updated = test_db_manager.update_assessment(
            scan_id,
            status="COMPLETED",
            risk_level="HIGH",
            risk_score=65.0,
            security_score=35.0,
            total_findings=3,
            high_count=2,
            medium_count=1,
        )
        assert updated is True

        record = test_db_manager.get_assessment(scan_id)
        assert record["status"] == "COMPLETED"
        assert record["risk_level"] == "HIGH"
        assert record["risk_score"] == 65.0
        assert record["security_score"] == 35.0
        assert record["high_count"] == 2

    def test_save_and_get_findings(self, test_db_manager: DatabaseManager):
        scan_id = test_db_manager.create_assessment(
            target="example.com",
            normalized_url="https://example.com/",
        )

        f1 = create_finding(
            title="Missing CSP",
            severity="HIGH",
            category="Security Headers",
            description="No CSP",
            evidence="CSP missing",
            recommendation="Add CSP",
        )
        f2 = create_finding(
            title="Missing HSTS",
            severity="MEDIUM",
            category="Security Headers",
            description="No HSTS",
            evidence="HSTS missing",
            recommendation="Add HSTS",
        )

        inserted = test_db_manager.save_findings_batch(scan_id, [f1, f2])
        assert inserted == 2

        all_findings = test_db_manager.get_findings(scan_id)
        assert len(all_findings) == 2
        assert all_findings[0]["finding_type"] == "MISCONFIGURATION"
        assert all_findings[0]["scope"] == "TARGET_DOMAIN"
        assert all_findings[0]["validated"] == 1

        high_findings = test_db_manager.get_findings(scan_id, severity="HIGH")
        assert len(high_findings) == 1
        assert high_findings[0]["title"] == "Missing CSP"

    def test_save_and_get_module_results(self, test_db_manager: DatabaseManager):
        scan_id = test_db_manager.create_assessment(
            target="example.com",
            normalized_url="https://example.com/",
        )

        test_db_manager.save_module_result(
            assessment_id=scan_id,
            module_name="reconnaissance",
            status="SUCCESS",
            duration_seconds=0.45,
            data={"ip": "93.184.216.34"},
            errors=[],
        )

        results = test_db_manager.get_module_results(scan_id)
        assert len(results) == 1
        assert results[0]["module_name"] == "reconnaissance"
        assert results[0]["data"]["ip"] == "93.184.216.34"

    def test_delete_assessment_cascade(self, test_db_manager: DatabaseManager):
        scan_id = test_db_manager.create_assessment(
            target="example.com",
            normalized_url="https://example.com/",
        )
        f = create_finding(
            title="Test Finding",
            severity="LOW",
            category="Test",
            description="Desc",
            evidence="Ev",
            recommendation="Rec",
        )
        test_db_manager.save_finding(scan_id, f)

        deleted = test_db_manager.delete_assessment(scan_id)
        assert deleted is True

        assert test_db_manager.get_assessment(scan_id) is None
        assert len(test_db_manager.get_findings(scan_id)) == 0

    def test_system_stats_calculation(self, test_db_manager: DatabaseManager):
        s1 = test_db_manager.create_assessment("t1", "https://t1.com/")
        test_db_manager.update_assessment(
            s1,
            status="COMPLETED",
            assessment_status="COMPLETE",
            assessment_coverage=80.0,
            critical_count=1,
            high_count=2,
            total_findings=3,
            security_score=50.0,
        )

        s2 = test_db_manager.create_assessment("t2", "https://t2.com/")
        test_db_manager.update_assessment(
            s2,
            status="COMPLETED",
            assessment_status="COMPLETE",
            assessment_coverage=80.0,
            critical_count=0,
            high_count=1,
            total_findings=1,
            security_score=80.0,
        )

        stats = test_db_manager.get_system_stats()
        assert stats["total_scans"] == 2
        assert stats["completed_scans"] == 2
        assert stats["total_critical"] == 1
        assert stats["total_high"] == 3
        assert stats["total_findings"] == 4
        assert stats["avg_security_score"] == 65.0
