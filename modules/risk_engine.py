"""Deterministic Risk Engine and Finding Deduplication for Web VAPT Framework."""

from __future__ import annotations

from core.deduplication import deduplicate_findings, generate_finding_fingerprint
from core.finding_mapper import OWASP_2025_MAPPING, cvss_to_severity, map_category_to_cwe, map_category_to_owasp
from core.models import FindingScope, FindingStatus, FindingType, RiskProfile, Severity
from core.risk_engine import calculate_risk_profile

OWASP_2025_CATEGORIES = OWASP_2025_MAPPING

__all__ = [
    "OWASP_2025_CATEGORIES",
    "OWASP_2025_MAPPING",
    "deduplicate_findings",
    "generate_finding_fingerprint",
    "calculate_risk_profile",
    "map_category_to_owasp",
    "map_category_to_cwe",
    "cvss_to_severity",
]
