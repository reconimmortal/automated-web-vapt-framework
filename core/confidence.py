"""Confidence scoring and false-positive reduction engine for Web VAPT Framework."""

from __future__ import annotations

from typing import Any, Dict, Optional
from core.models import Confidence, FindingStatus, FindingType


def evaluate_confidence(finding: Dict[str, Any]) -> str:
    """Evaluate and assign a deterministic confidence score (HIGH, MEDIUM, LOW).

    Evaluates evidence quality, HTTP proof, state-change confirmation, and scanner error status.
    """
    title = str(finding.get("title", "")).lower()
    desc = str(finding.get("description", "")).lower()
    evidence = str(finding.get("evidence", "")).lower()
    status = str(finding.get("status", "")).upper()
    finding_type = str(finding.get("finding_type", "")).upper()
    validated = bool(finding.get("validated", True))
    supplied_confidence = str(finding.get("confidence", "")).upper()

    if "no waf signature observed" in title:
        return Confidence.LOW.value
    if supplied_confidence in (Confidence.LOW.value, Confidence.MEDIUM.value):
        return supplied_confidence

    # 1. Scanner Error & Inconclusive items must NEVER be HIGH confidence
    error_terms = ["timeout", "timed out", "connection refused", "dns resolution failed", "unavailable", "scan failed"]
    if any(k in title or k in desc for k in error_terms) or status in (FindingStatus.INCONCLUSIVE.value, FindingStatus.ERROR.value) or finding_type == FindingType.INCONCLUSIVE.value:
        return Confidence.LOW.value

    # 2. Absence of concrete evidence drops confidence to LOW
    if not evidence or evidence in ("n/a", "none", "null", "no evidence", "{}"):
        return Confidence.LOW.value

    # 3. Direct verification proofs produce HIGH confidence
    # (Exact header dump, DNS record text, cryptographic cert fields, verified reflection payload)
    high_proof_indicators = [
        "raw header:", "missing header:", "dns txt:", "cert expires:", "tls version:",
        "reflected payload confirmed:", "git repository index detected:", "env file keys found:",
        "subsequent get verified:", "allowed methods header:", "cookie header:"
    ]
    if any(h in evidence for h in high_proof_indicators) and validated:
        return Confidence.HIGH.value

    # 4. State-changing HTTP methods without read-back proof are MEDIUM or LOW
    if any(m in title for m in ["http put", "http delete", "file upload"]) and "verified via" not in evidence:
        return Confidence.LOW.value

    # 5. Potential / Unverified findings are MEDIUM
    if status == FindingStatus.POTENTIAL.value or not validated:
        return Confidence.MEDIUM.value

    # Default to HIGH for structured observed findings with evidence
    return Confidence.HIGH.value
