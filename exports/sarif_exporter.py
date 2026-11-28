"""OASIS SARIF v2.1.0 Standard Security Exporter for Web VAPT Framework.

Generates industry-standard SARIF files compatible with GitHub Code Scanning,
VS Code SARIF Viewer, SonarQube, and enterprise CI/CD security pipelines.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from config import config
from core.owasp import OWASP_2025_CATEGORIES, OWASP_COVERAGE, OWASP_VERSION
from core.redaction import redact_sensitive_data, safe_json_dumps


def _map_severity_to_sarif_level(severity: str) -> str:
    """Map VAPT severity to SARIF v2.1.0 result level (error, warning, note, none)."""
    sev = str(severity).upper()
    if sev in ("CRITICAL", "HIGH"):
        return "error"
    elif sev in ("MEDIUM", "LOW"):
        return "warning"
    elif sev == "INFO":
        return "note"
    return "none"


def export_assessment_sarif(
    assessment: Dict[str, Any],
    findings: List[Dict[str, Any]],
    output_path: Optional[Path] = None,
) -> str:
    """Generate an OASIS SARIF v2.1.0 compliant JSON artifact.

    Args:
        assessment: Assessment record dictionary
        findings: Normalized and deduplicated findings
        output_path: Optional destination path

    Returns:
        Absolute string path to the saved SARIF file
    """
    export_dir = config.BASE_DIR / "exports" / "sarif"
    export_dir.mkdir(parents=True, exist_ok=True)

    scan_id = str(assessment.get("id", "unknown"))[:8]
    dest_path = output_path or (export_dir / f"assessment_{scan_id}.sarif")

    target_uri = assessment.get("normalized_url") or assessment.get("target") or "https://target.local/"

    # Deduplicate rules by CWE / ruleId
    rules_map: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        rule_id = f.get("cwe") or f.get("fingerprint") or "CWE-16"
        rule_name = f.get("title", "Security Finding")
        level = _map_severity_to_sarif_level(f.get("severity", "INFO"))

        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": rule_name,
                "shortDescription": {
                    "text": rule_name,
                },
                "fullDescription": {
                    "text": redact_sensitive_data(f.get("description", "")),
                },
                "help": {
                    "text": redact_sensitive_data(f.get("recommendation", "Review and remediate according to best practices.")),
                },
                "properties": {
                    "tags": ["security", f.get("category", "General"), f.get("owasp", "")],
                    "security-severity": str(f.get("cvss") or 5.0),
                },
            }

        # Build individual SARIF result item
        result_item = {
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": redact_sensitive_data(f"{f.get('title')}: {f.get('description')}\nEvidence: {f.get('evidence')}"),
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": redact_sensitive_data(f.get("url_checked") or f.get("target") or target_uri),
                        },
                        "region": {
                            "startLine": 1,
                        },
                    },
                }
            ],
            "properties": {
                "finding_id": f.get("finding_id") or f.get("id"),
                "severity": f.get("severity"),
                "confidence": f.get("confidence"),
                "category": f.get("category"),
                "owasp": f.get("owasp"),
                "owasp_id": f.get("owasp_id"),
                "owasp_name": f.get("owasp_name"),
                "owasp_version": f.get("owasp_version"),
                "cwe": f.get("cwe"),
                "cvss": f.get("cvss"),
                "status": f.get("status"),
                "url_checked": f.get("url_checked") or f.get("target") or target_uri,
                "confidence_level": f.get("confidence_level"),
                "false_positive_notes": f.get("false_positive_notes"),
                "remediation_status": f.get("remediation_status", "OPEN"),
            },
        }
        results.append(result_item)

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": config.PROJECT_NAME,
                        "version": config.VERSION,
                        "informationUri": "https://github.com/vapt-project/web-vapt-framework",
                        "rules": list(rules_map.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": assessment.get("start_time"),
                        "endTimeUtc": assessment.get("end_time"),
                    }
                ],
                "properties": {
                    "owasp_version": OWASP_VERSION,
                    "taxonomy_verification_note": (
                        "VERIFY AGAINST OFFICIAL LIST: confirm exact category names at "
                        "https://owasp.org/Top10/2025/ before external reporting."
                    ),
                    "automated_scanning_disclaimer": "Automated scanning cannot find every vulnerability; manual testing is required.",
                    "coverage_and_limitations": [
                        {
                            "owasp_id": category_id,
                            "owasp_name": category_name,
                            **OWASP_COVERAGE[category_id],
                        }
                        for category_id, category_name in OWASP_2025_CATEGORIES.items()
                    ],
                },
                "results": results,
            }
        ],
    }

    with open(dest_path, "w", encoding="utf-8") as f:
        f.write(safe_json_dumps(sarif_doc))

    return str(dest_path)
