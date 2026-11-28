"""Unit tests for CVE and vulnerability intelligence correlation."""

from __future__ import annotations

import pytest
from modules.cve_lookup import correlate_technologies_with_cves, lookup_cves_for_technology


def test_cve_lookup_confirmed_match():
    """Verify confirmed CVE match when detected version falls in affected range."""
    matches = lookup_cves_for_technology("Apache", version="2.4.49")
    assert len(matches) > 0
    confirmed = [m for m in matches if m["match_confidence"] == "CONFIRMED_MATCH"]
    assert len(confirmed) > 0
    assert any("CVE-2021-41773" in m["cve_id"] for m in confirmed)


def test_cve_lookup_insufficient_version():
    """Verify insufficient version evidence tag when no version is supplied."""
    matches = lookup_cves_for_technology("Apache", version="unknown")
    assert len(matches) > 0
    assert all(m["match_confidence"] == "INSUFFICIENT_VERSION_EVIDENCE" for m in matches)


def test_cve_lookup_no_match():
    """Verify unknown product returns empty match list."""
    matches = lookup_cves_for_technology("CustomProprietaryServer", version="1.0.0")
    assert len(matches) == 0


def test_correlate_technologies_with_cves():
    """Verify full technology list correlation and finding generation."""
    techs = [
        {"name": "Apache", "version": "2.4.49"},
        {"name": "React", "version": "18.2.0"},
    ]
    cves, findings = correlate_technologies_with_cves(techs)
    assert len(cves) > 0
    assert len(findings) > 0
    assert any("A03:2025" in f.get("owasp", "") for f in findings)
