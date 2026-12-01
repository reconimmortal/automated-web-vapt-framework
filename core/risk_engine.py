"""Deterministic Risk Engine and Security Posture Scoring for Web VAPT Framework."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from config import config
from core.deduplication import deduplicate_findings
from core.models import (
    FindingScope,
    FindingStatus,
    FindingSummary,
    FindingType,
    RiskProfile,
    Severity,
)
from core.scan_plan import CORE_MODULES


def _human_excluded(finding: Dict[str, Any]) -> bool:
    return str(finding.get("human_review_decision", "")).upper() in {
        "FALSE_POSITIVE",
        "ACCEPTED_RISK",
    }


def compute_finding_summary(findings: List[Dict[str, Any]]) -> FindingSummary:
    """Centralized function to compute standardized finding summary counts."""
    deduped = deduplicate_findings(findings)
    confirmed_findings = []
    inconclusive_count = 0
    out_of_scope_count = 0
    unverified_count = 0
    suppressed_count = 0

    for f in deduped:
        status = str(f.get("verification_status") or f.get("status", FindingStatus.CONFIRMED.value)).upper()
        scope = str(f.get("scope", FindingScope.TARGET_DOMAIN.value)).upper()
        ftype = str(f.get("classification") or f.get("finding_type", FindingType.VULNERABILITY.value)).upper()

        if _human_excluded(f) or status == FindingStatus.SUPPRESSED.value:
            suppressed_count += 1
        elif status == FindingStatus.OUT_OF_SCOPE.value or scope in (
            FindingScope.PLATFORM_DOMAIN.value,
            FindingScope.THIRD_PARTY_DOMAIN.value,
            FindingScope.EXTERNAL_INFRASTRUCTURE.value,
        ):
            out_of_scope_count += 1
        elif status in (FindingStatus.INCONCLUSIVE.value, FindingStatus.ERROR.value) or ftype == FindingType.INCONCLUSIVE.value:
            inconclusive_count += 1
        elif status == FindingStatus.UNVERIFIED.value or not f.get("validated", True):
            unverified_count += 1
        else:
            confirmed_findings.append(f)

    crit_c = sum(1 for f in confirmed_findings if str(f.get("severity", "")).upper() == Severity.CRITICAL.value)
    high_c = sum(1 for f in confirmed_findings if str(f.get("severity", "")).upper() == Severity.HIGH.value)
    med_c = sum(1 for f in confirmed_findings if str(f.get("severity", "")).upper() == Severity.MEDIUM.value)
    low_c = sum(1 for f in confirmed_findings if str(f.get("severity", "")).upper() == Severity.LOW.value)
    info_c = sum(1 for f in confirmed_findings if str(f.get("severity", "")).upper() == Severity.INFO.value)

    return FindingSummary(
        total_findings=len(deduped),
        confirmed_count=len(confirmed_findings),
        inconclusive_count=inconclusive_count,
        out_of_scope_count=out_of_scope_count,
        unverified_count=unverified_count,
        suppressed_count=suppressed_count,
        critical_count=crit_c,
        high_count=high_c,
        medium_count=med_c,
        low_count=low_c,
        info_count=info_c,
    )


def calculate_risk_profile(
    findings: List[Dict[str, Any]],
    module_results: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Calculate deterministic risk metrics, security posture score, and assessment coverage.

    Only consumes validated, in-scope, confirmed/potential findings. Excludes inconclusive,
    unverified, out-of-scope, and suppressed findings from target risk score calculation.

    Returns:
        Structured dictionary matching RiskProfile schema.
    """
    deduped = deduplicate_findings(findings)

    in_scope_findings = []
    out_of_scope_findings = []
    inconclusive_findings = []
    out_of_scope_count = 0
    inconclusive_count = 0
    unverified_count = 0
    suppressed_count = 0

    for f in deduped:
        status = str(f.get("verification_status") or f.get("status", FindingStatus.CONFIRMED.value)).upper()
        scope = str(f.get("scope", FindingScope.TARGET_DOMAIN.value)).upper()
        finding_type = str(f.get("classification") or f.get("finding_type", FindingType.VULNERABILITY.value)).upper()

        if _human_excluded(f) or status == FindingStatus.SUPPRESSED.value:
            suppressed_count += 1
            continue
        if status == FindingStatus.OUT_OF_SCOPE.value or scope in (
            FindingScope.PLATFORM_DOMAIN.value,
            FindingScope.THIRD_PARTY_DOMAIN.value,
            FindingScope.EXTERNAL_INFRASTRUCTURE.value,
        ):
            out_of_scope_count += 1
            out_of_scope_findings.append(f)
            continue
        if status in (FindingStatus.INCONCLUSIVE.value, FindingStatus.ERROR.value) or finding_type == FindingType.INCONCLUSIVE.value or status == FindingStatus.POTENTIAL.value:
            inconclusive_count += 1
            inconclusive_findings.append(f)
            continue
        if status == FindingStatus.UNVERIFIED.value or not f.get("validated", True):
            unverified_count += 1
            continue

        in_scope_findings.append(f)

    counts = {
        "critical_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "info_count": 0,
    }

    for f in in_scope_findings:
        sev = str(f.get("severity", Severity.INFO.value)).upper()
        if sev == Severity.CRITICAL.value:
            counts["critical_count"] += 1
        elif sev == Severity.HIGH.value:
            counts["high_count"] += 1
        elif sev == Severity.MEDIUM.value:
            counts["medium_count"] += 1
        elif sev == Severity.LOW.value:
            counts["low_count"] += 1
        else:
            counts["info_count"] += 1

    total_findings = len(deduped)

    # 1. Calculate Raw Risk Score (0 - 100)
    # Weights: Critical*10 + High*7 + Medium*4 + Low*1
    weights = config.RISK_WEIGHTS
    raw_risk = (
        counts["critical_count"] * weights.get("CRITICAL", 10.0)
        + counts["high_count"] * weights.get("HIGH", 7.0)
        + counts["medium_count"] * weights.get("MEDIUM", 4.0)
        + counts["low_count"] * weights.get("LOW", 1.0)
    )
    risk_score = min(100.0, round(raw_risk, 1))

    # 2. Calculate Security Posture Score (0 - 100)
    # Penalty model: 100 - (Critical*25 + High*15 + Medium*8 + Low*2)
    penalty = (
        counts["critical_count"] * 25.0
        + counts["high_count"] * 15.0
        + counts["medium_count"] * 8.0
        + counts["low_count"] * 2.0
    )
    security_score = max(0.0, round(100.0 - penalty, 1))

    # 3. Calculate Assessment Coverage (0 - 100%)
    module_results = module_results or []

    def normalized_module_status(module: Dict[str, Any]) -> str:
        return str(module.get("status", "")).upper().replace("_", " ").strip()

    completed_statuses = {"SUCCESS", "NOT APPLICABLE", "N/A"}
    successful_modules = sum(
        1 for module in module_results
        if normalized_module_status(module) in completed_statuses
        and not module.get("errors")
    )
    assessment_coverage = (
        round((successful_modules / len(module_results)) * 100.0, 1)
        if module_results
        else 0.0
    )

    core_modules_ran = False
    if module_results:
        completed_names = {
            str(module.get("module_name", ""))
            for module in module_results
            if normalized_module_status(module) == "SUCCESS"
            and not module.get("errors")
        }
        core_modules_ran = all(name in completed_names for name in CORE_MODULES)

    all_modules_ran = all(
        normalized_module_status(module) in completed_statuses
        for module in (module_results or [])
    )
    if module_results and assessment_coverage >= 100.0 and all_modules_ran:
        assessment_status = "COMPLETE"
        assessment_confidence = "HIGH"
    else:
        assessment_status = "PARTIAL"
        if assessment_coverage >= 90.0:
            assessment_confidence = "HIGH"
        elif assessment_coverage >= 70.0:
            assessment_confidence = "MEDIUM"
        else:
            assessment_confidence = "LOW"

    # 4. Determine Qualitative Risk Level
    if counts["critical_count"] > 0:
        risk_level = Severity.CRITICAL.value
    elif counts["high_count"] > 0:
        risk_level = Severity.HIGH.value
    elif counts["medium_count"] > 0:
        risk_level = Severity.MEDIUM.value
    elif counts["low_count"] > 0:
        risk_level = Severity.LOW.value
    else:
        risk_level = Severity.INFO.value

    if assessment_status == "PARTIAL" or assessment_coverage < 60.0:
        security_score = None
    elif security_score == 100.0 and (assessment_coverage < 80.0 or not core_modules_ran):
        security_score = None

    return {
        "deduplicated_findings": deduped,
        "in_scope_findings": in_scope_findings,
        "out_of_scope_findings": out_of_scope_findings,
        "inconclusive_findings": inconclusive_findings,
        "total_findings": total_findings,
        "in_scope_count": len(in_scope_findings),
        "critical_count": counts["critical_count"],
        "high_count": counts["high_count"],
        "medium_count": counts["medium_count"],
        "low_count": counts["low_count"],
        "info_count": counts["info_count"],
        "out_of_scope_count": out_of_scope_count,
        "inconclusive_count": inconclusive_count,
        "unverified_count": unverified_count,
        "suppressed_count": suppressed_count,
        "risk_score": risk_score,
        "security_score": security_score,
        "assessment_coverage": assessment_coverage,
        "assessment_status": assessment_status,
        "assessment_confidence": assessment_confidence,
        "assessment_warning": (
            "PARTIAL ASSESSMENT — Automated results are incomplete; manual testing is required."
            if assessment_status == "PARTIAL"
            else None
        ),
        "risk_level": risk_level,
        "level": risk_level,
        "score": risk_score,
        "finding_counts": {
            "CRITICAL": counts["critical_count"],
            "HIGH": counts["high_count"],
            "MEDIUM": counts["medium_count"],
            "LOW": counts["low_count"],
            "INFO": counts["info_count"],
        },
    }
