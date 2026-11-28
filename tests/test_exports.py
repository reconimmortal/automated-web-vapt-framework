"""Unit tests for Export Formats (JSON, CSV, and SARIF v2.1.0)."""

from __future__ import annotations

import csv
import json
from pathlib import Path
import pytest
from exports.csv_exporter import export_assessment_csv
from exports.json_exporter import export_assessment_json
from exports.sarif_exporter import export_assessment_sarif
from exports.bug_bounty_markdown import render_bug_bounty_markdown
from modules.common import create_finding


@pytest.fixture
def sample_assessment_data():
    assessment = {
        "id": "12345678-abcd-ef01-2345-6789abcdef01",
        "target": "https://example.com",
        "normalized_url": "https://example.com/",
        "status": "COMPLETED",
        "start_time": "2026-08-27T12:00:00Z",
        "end_time": "2026-08-27T12:05:00Z",
        "risk_level": "HIGH",
        "risk_score": 70.0,
        "security_score": 30.0,
        "critical_count": 1,
        "high_count": 2,
        "medium_count": 1,
        "low_count": 0,
        "info_count": 0,
    }
    findings = [
        create_finding(
            title="SQL Injection in Login Form",
            severity="CRITICAL",
            category="Injection Flaws",
            description="Vulnerable parameter id.",
            evidence="Parameter id=' OR 1=1-- returned HTTP 200",
            recommendation="Use parameterized queries.",
            owasp="A05:2025-Injection",
            cwe="CWE-89",
            cvss=9.8,
            target="https://example.com/login",
        ),
        create_finding(
            title="Missing CSP Header",
            severity="HIGH",
            category="Security Headers",
            description="Content-Security-Policy header is missing.",
            evidence="No CSP header in response.",
            recommendation="Add CSP header.",
            owasp="A02:2025-Security Misconfiguration",
            cwe="CWE-693",
            cvss=7.5,
            target="https://example.com/",
        ),
    ]
    return assessment, findings


def test_json_export_structure(sample_assessment_data, tmp_path: Path):
    """Verify generated JSON matches full assessment schema."""
    assessment, findings = sample_assessment_data
    out_file = tmp_path / "assessment.json"

    export_path = export_assessment_json(assessment, findings, output_path=out_file)
    assert Path(export_path).exists()

    with open(export_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert "framework" in data
    assert data["assessment"]["id"] == assessment["id"]
    assert len(data["findings"]) == 2
    assert data["summary"]["risk_level"] == "HIGH"
    assert data["findings"][0]["owasp_version"] == "2025"
    assert data["findings"][0]["owasp_id"] == "A05"
    assert len(data["coverage_and_limitations"]["categories"]) == 10
    assert data["coverage_and_limitations"]["taxonomy_source"] == "https://top10.owasp.org/2025/"


def test_csv_export_structure(sample_assessment_data, tmp_path: Path):
    """Verify generated CSV contains correct headers and normalized rows."""
    assessment, findings = sample_assessment_data
    out_file = tmp_path / "findings.csv"

    export_path = export_assessment_csv(assessment, findings, output_path=out_file)
    assert Path(export_path).exists()

    with open(export_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    assert len(rows) == 2
    assert "severity" in reader.fieldnames
    assert "owasp" in reader.fieldnames
    assert "cwe" in reader.fieldnames
    assert rows[0]["severity"] == "CRITICAL"
    assert rows[0]["cwe"] == "CWE-89"
    assert rows[0]["owasp_version"] == "2025"
    assert rows[0]["owasp_id"] == "A05"


def test_sarif_export_structure(sample_assessment_data, tmp_path: Path):
    """Verify generated SARIF conforms to OASIS SARIF v2.1.0 schema."""
    assessment, findings = sample_assessment_data
    out_file = tmp_path / "report.sarif"

    export_path = export_assessment_sarif(assessment, findings, output_path=out_file)
    assert Path(export_path).exists()

    with open(export_path, "r", encoding="utf-8") as f:
        sarif = json.load(f)

    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    assert "tool" in run
    assert run["tool"]["driver"]["name"] is not None
    assert len(run["results"]) == 2
    assert run["results"][0]["ruleId"] == "CWE-89"
    assert run["results"][0]["level"] == "error"
    assert run["results"][0]["properties"]["owasp_version"] == "2025"
    assert len(run["properties"]["coverage_and_limitations"]) == 10
    assert run["properties"]["taxonomy_source"] == "https://top10.owasp.org/2025/"


def test_bug_bounty_markdown_includes_confirmed_findings_only():
    markdown = render_bug_bounty_markdown(
        {"normalized_url": "http://127.0.0.1/"},
        [
            {
                "title": "Confirmed issue",
                "confidence_level": "Confirmed",
                "description": "A verified condition.",
                "evidence": "Authorization: Bearer abc123",
                "impact": "Sensitive data exposure.",
                "recommendation": "Enforce authorization.",
                "url_checked": "http://127.0.0.1/item",
            },
            {
                "title": "Likely issue",
                "confidence_level": "Likely",
                "description": "Not confirmed.",
            },
        ],
    )
    assert "Confirmed issue" in markdown
    assert "Likely issue" not in markdown
    assert "[REDACTED]" in markdown
