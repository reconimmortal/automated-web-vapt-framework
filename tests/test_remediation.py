"""Unit tests for Remediation Lifecycle Tracking."""

from __future__ import annotations

import pytest
from modules.common import create_finding
from modules.database_manager import DatabaseManager
from core.models import FindingType
from core.remediation import REMEDIATION_LIBRARY, get_remediation_entry


def test_remediation_lifecycle_flow(test_db_manager: DatabaseManager):
    """Verify finding auto-enrollment in remediation tracker and status transitions."""
    scan_id = test_db_manager.create_assessment("https://example.com", "https://example.com/")

    f = create_finding(
        title="Missing CSP",
        severity="HIGH",
        category="Security Headers",
        description="CSP header is missing.",
        evidence="No CSP",
        recommendation="Add CSP",
        target="https://example.com",
    )
    test_db_manager.save_findings_batch(scan_id, [f])

    items = test_db_manager.list_remediation_items()
    assert len(items) >= 1
    fp = items[0]["finding_fingerprint"]
    assert items[0]["status"] == "OPEN"

    # Transition to IN_PROGRESS
    updated = test_db_manager.update_remediation_status(
        finding_fingerprint=fp,
        status="IN_PROGRESS",
        owner="security-eng@company.com",
        notes="Branch fix/csp-headers created.",
    )
    assert updated is True

    in_progress_items = test_db_manager.list_remediation_items(status="IN_PROGRESS")
    assert len(in_progress_items) == 1
    assert in_progress_items[0]["assigned_owner"] == "security-eng@company.com"

    # Resolve
    resolved = test_db_manager.update_remediation_status(
        finding_fingerprint=fp,
        status="RESOLVED",
        notes="Merged into production.",
        retest_result="Verified fixed.",
    )
    assert resolved is True

    resolved_items = test_db_manager.list_remediation_items(status="RESOLVED")
    assert len(resolved_items) == 1
    assert resolved_items[0]["resolved_at"] is not None


def test_every_finding_type_has_remediation():
    for finding_type in FindingType:
        entry = get_remediation_entry(finding_type.value)
        assert entry["explanation"]
        assert entry["steps"]
        assert entry["example"]
        assert entry["verification"]
        assert entry["references"]
        assert finding_type.value in REMEDIATION_LIBRARY
