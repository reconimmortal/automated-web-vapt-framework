"""Structured JSON Assessment Exporter for Web VAPT Framework."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from config import config
from core.owasp import OWASP_2025_CATEGORIES, OWASP_COVERAGE, OWASP_VERSION
from core.redaction import safe_json_dumps
from core.scan_plan import CORE_MODULES


def export_assessment_json(
    assessment: Dict[str, Any],
    findings: List[Dict[str, Any]],
    modules: Optional[List[Dict[str, Any]]] = None,
    attack_surface: Optional[Dict[str, Any]] = None,
    output_path: Optional[Path] = None,
) -> str:
    """Generate a comprehensive, machine-readable JSON document of the security assessment.

    Args:
        assessment: Assessment record dictionary
        findings: Normalized and deduplicated findings
        modules: Execution traces of all assessment modules
        attack_surface: External attack surface inventory mapping
        output_path: Optional destination path

    Returns:
        Absolute string path to the saved JSON file
    """
    export_dir = config.BASE_DIR / "exports" / "json"
    export_dir.mkdir(parents=True, exist_ok=True)

    scan_id = str(assessment.get("id", "unknown"))[:8]
    dest_path = output_path or (export_dir / f"assessment_{scan_id}.json")

    cov_raw = assessment.get("assessment_coverage")
    if cov_raw is None:
        coverage = None
    else:
        try:
            coverage = round(float(cov_raw), 1)
        except (ValueError, TypeError):
            coverage = None

    status = str(assessment.get("assessment_status") or "UNKNOWN").upper()
    conf = assessment.get("assessment_confidence") or "—"
    warning = assessment.get("assessment_warning")
    module_names_completed = {
        str(module.get("module_name", ""))
        for module in (modules or [])
        if str(module.get("status", "")).upper() in ("SUCCESS", "WARNING")
        and not module.get("errors")
    }
    all_core_modules_ran = all(name in module_names_completed for name in CORE_MODULES)
    score = assessment.get("security_score")
    try:
        numeric_coverage = float(coverage) if coverage is not None else 0.0
        numeric_score = float(score) if score is not None else None
    except (ValueError, TypeError):
        numeric_coverage, numeric_score = 0.0, None
    if (
        status == "PARTIAL"
        or numeric_coverage < 60.0
        or (
            numeric_score == 100.0
            and (numeric_coverage < 80.0 or not all_core_modules_ran)
        )
    ):
        score = None

    assessment_copy = dict(assessment)
    assessment_copy["assessment_coverage"] = coverage
    assessment_copy["assessment_status"] = status
    assessment_copy["assessment_confidence"] = conf
    assessment_copy["assessment_warning"] = warning
    assessment_copy["security_score"] = score

    payload = {
        "framework": {
            "name": config.PROJECT_NAME,
            "version": config.VERSION,
            "description": config.DESCRIPTION,
        },
        "assessment": assessment_copy,
        "summary": {
            "target": assessment.get("normalized_url") or assessment.get("target"),
            "risk_level": assessment.get("risk_level"),
            "security_score": score,
            "assessment_coverage": coverage,
            "assessment_status": status,
            "assessment_confidence": conf,
            "assessment_warning": warning,
            "total_findings": len(findings),
            "critical_count": assessment.get("critical_count", 0),
            "high_count": assessment.get("high_count", 0),
            "medium_count": assessment.get("medium_count", 0),
            "low_count": assessment.get("low_count", 0),
            "info_count": assessment.get("info_count", 0),
        },
        "findings": findings,
        "coverage_and_limitations": {
            "owasp_version": OWASP_VERSION,
            "taxonomy_verification_note": (
                "VERIFY AGAINST OFFICIAL LIST: confirm exact category names at "
                "https://owasp.org/Top10/2025/ before external reporting."
            ),
            "automated_scanning_disclaimer": "Automated scanning cannot find every vulnerability; manual testing is required.",
            "categories": [
                {
                    "owasp_id": category_id,
                    "owasp_name": category_name,
                    **OWASP_COVERAGE[category_id],
                }
                for category_id, category_name in OWASP_2025_CATEGORIES.items()
            ],
        },
        "attack_surface": attack_surface or {},
        "modules": modules or [],
    }

    with open(dest_path, "w", encoding="utf-8") as f:
        f.write(safe_json_dumps(payload))

    return str(dest_path)
