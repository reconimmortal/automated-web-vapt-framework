"""Normalized CSV Findings Exporter for Web VAPT Framework."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Dict, List, Optional
from config import config
from core.redaction import redact_sensitive_data


def export_assessment_csv(
    assessment: Dict[str, Any],
    findings: List[Dict[str, Any]],
    output_path: Optional[Path] = None,
) -> str:
    """Generate a tabular CSV export of normalized security findings.

    Args:
        assessment: Assessment record dictionary
        findings: Normalized and deduplicated findings
        output_path: Optional destination path

    Returns:
        Absolute string path to the saved CSV file
    """
    export_dir = config.BASE_DIR / "exports" / "csv"
    export_dir.mkdir(parents=True, exist_ok=True)

    scan_id = str(assessment.get("id", "unknown"))[:8]
    dest_path = output_path or (export_dir / f"findings_{scan_id}.csv")

    fieldnames = [
        "finding_id",
        "title",
        "severity",
        "confidence",
        "confidence_level",
        "category",
        "status",
        "owasp",
        "owasp_id",
        "owasp_name",
        "owasp_version",
        "cwe",
        "cvss",
        "target",
        "url_checked",
        "false_positive_notes",
        "affected_component",
        "remediation_status",
        "remediation_effort",
        "evidence",
        "recommendation",
    ]

    with open(dest_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for finding in findings:
            writer.writerow({
                "finding_id": finding.get("finding_id") or finding.get("id", ""),
                "title": finding.get("title", ""),
                "severity": finding.get("severity", ""),
                "confidence": finding.get("confidence", ""),
                "confidence_level": finding.get("confidence_level", ""),
                "category": finding.get("category", ""),
                "status": finding.get("status", ""),
                "owasp": finding.get("owasp", ""),
                "owasp_id": finding.get("owasp_id", ""),
                "owasp_name": finding.get("owasp_name", ""),
                "owasp_version": finding.get("owasp_version", ""),
                "cwe": finding.get("cwe", ""),
                "cvss": finding.get("cvss", ""),
                "target": redact_sensitive_data(finding.get("target", assessment.get("normalized_url", ""))),
                "url_checked": redact_sensitive_data(finding.get("url_checked") or finding.get("target") or assessment.get("normalized_url", "")),
                "false_positive_notes": finding.get("false_positive_notes", ""),
                "affected_component": finding.get("affected_component", ""),
                "remediation_status": finding.get("remediation_status", "OPEN"),
                "remediation_effort": finding.get("remediation_effort", "LOW"),
                "evidence": redact_sensitive_data(finding.get("evidence", "")).replace("\n", " "),
                "recommendation": finding.get("recommendation", "").replace("\n", " "),
            })

    return str(dest_path)
