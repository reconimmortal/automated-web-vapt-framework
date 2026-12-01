"""Common utilities, data structures, and schemas for Web VAPT Framework.

Provides backward-compatible exports from core models, taxonomies, logging,
and safe HTTP request handlers.
"""

from __future__ import annotations

import logging
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests
from config import config
from core.engagement import active_request_context, guard_request, wait_for_request
from core.exceptions import ScanStoppedError
from core.redaction import redact_sensitive_data
from core.remediation import get_remediation_entry

# Core Re-exports for architectural cleanliness and backwards compatibility
from core.exceptions import (
    DatabaseError,
    ModuleExecutionError,
    ReportGenerationError,
    ScopeViolationError,
    TargetValidationError,
    VAPTError,
)
from core.logging_config import get_logger, setup_logger
from core.models import (
    AuthorizationRecord,
    AuthorizationStatus,
    Category,
    ClientRecord,
    Confidence,
    CVEEntry,
    Finding,
    FindingScope,
    FindingStatus,
    FindingType,
    ModuleResult,
    ModuleStatus,
    ProjectRecord,
    RemediationStatus,
    RetestRecord,
    RiskProfile,
    ScanProfile,
    Severity,
    TargetInfo,
)
from core.normalizer import normalize_and_validate_finding, resolve_finding_impact
from core.finding_mapper import map_category_to_cwe
from core.owasp import OWASP_VERSION, map_finding_to_owasp


def create_finding(
    title: str,
    severity: str,
    category: str,
    description: str,
    evidence: str,
    recommendation: str,
    finding_type: Optional[str] = None,
    classification: Optional[str] = None,
    verification_status: Optional[str] = None,
    owasp: Optional[str] = None,
    wstg_id: Optional[str] = None,
    cwe: Optional[str] = None,
    cve: Optional[str] = None,
    cpe: Optional[str] = None,
    cvss: Optional[float] = None,
    cvss_vector: Optional[str] = None,
    epss_score: Optional[float] = None,
    epss_percentile: Optional[float] = None,
    cisa_kev: bool = False,
    confidence: str = Confidence.HIGH.value,
    impact: Optional[str] = None,
    status: Optional[str] = None,
    scope: Optional[str] = None,
    security_control: Optional[str] = None,
    validated: bool = True,
    remediation_effort: str = "LOW",
    source_module: Optional[str] = None,
    source_modules: Optional[Any] = None,
    target: Optional[str] = None,
    affected_component: Optional[str] = None,
    url_checked: Optional[str] = None,
    confidence_level: Optional[str] = None,
    false_positive_notes: Optional[str] = None,
) -> Dict[str, Any]:
    """Helper factory function to create a standardized finding dictionary."""
    norm_severity = str(severity).upper()
    if norm_severity not in Severity.__members__:
        norm_severity = Severity.INFO.value

    norm_confidence = str(confidence).upper()
    if norm_confidence not in Confidence.__members__:
        norm_confidence = Confidence.HIGH.value

    # Determine finding type and classification
    if classification:
        norm_classification = str(classification).upper()
        if norm_classification not in FindingType.__members__:
            norm_classification = FindingType.VULNERABILITY.value
        norm_finding_type = norm_classification
    elif finding_type:
        norm_finding_type = str(finding_type).upper()
        if norm_finding_type not in FindingType.__members__:
            norm_finding_type = FindingType.VULNERABILITY.value
        norm_classification = norm_finding_type
    else:
        if norm_severity == Severity.INFO.value:
            norm_finding_type = FindingType.INFORMATIONAL.value
        elif "misconfiguration" in category.lower() or "headers" in category.lower() or "missing" in title.lower():
            norm_finding_type = FindingType.MISCONFIGURATION.value
        else:
            norm_finding_type = FindingType.VULNERABILITY.value
        norm_classification = norm_finding_type

    # Determine verification status
    if verification_status:
        norm_ver_status = str(verification_status).upper()
        if norm_ver_status in FindingStatus.__members__:
            norm_status = norm_ver_status
        else:
            norm_status = FindingStatus.CONFIRMED.value
    elif status:
        if status.upper() in ("OPEN", "CONFIRMED"):
            norm_status = FindingStatus.CONFIRMED.value
        elif status.upper() in FindingStatus.__members__:
            norm_status = status.upper()
        else:
            norm_status = FindingStatus.CONFIRMED.value
    else:
        norm_status = FindingStatus.CONFIRMED.value

    if not scope or str(scope).upper() not in FindingScope.__members__:
        norm_scope = FindingScope.TARGET_DOMAIN.value
    else:
        norm_scope = str(scope).upper()

    if source_modules:
        if isinstance(source_modules, list):
            sources = list(source_modules)
        else:
            sources = [str(source_modules)]
    elif source_module:
        sources = [source_module]
    else:
        sources = []

    evidence_missing = str(evidence or "").strip().lower() in ("", "n/a", "none", "null", "no evidence")
    if evidence_missing:
        norm_severity = Severity.INFO.value
        norm_finding_type = FindingType.INFORMATIONAL.value
        norm_classification = FindingType.INFORMATIONAL.value
        norm_status = FindingStatus.UNVERIFIED.value
        norm_ver_status = FindingStatus.UNVERIFIED.value
        norm_confidence = Confidence.LOW.value

    evidence = redact_sensitive_data(evidence or "")
    target = redact_sensitive_data(target or "") or None

    resolved_impact = resolve_finding_impact(
        title=title,
        category=category,
        finding_type=norm_finding_type,
        custom_impact=impact,
    )
    owasp_id, owasp_name = map_finding_to_owasp(f"{category} {title}")
    confidence_label = confidence_level or (
        "Informational"
        if evidence_missing or norm_severity == Severity.INFO.value or norm_finding_type in (
            FindingType.INFORMATIONAL.value,
            FindingType.OBSERVATION.value,
            FindingType.INCONCLUSIVE.value,
        )
        else "Confirmed" if norm_confidence == Confidence.HIGH.value and norm_status == FindingStatus.CONFIRMED.value
        else "Likely"
    )

    finding = Finding(
        title=title,
        severity=norm_severity,
        category=category,
        description=redact_sensitive_data(description),
        evidence=evidence or "",
        recommendation=redact_sensitive_data(recommendation),
        url_checked=url_checked or target,
        confidence_level=confidence_label,
        false_positive_notes=false_positive_notes or (
            "Automated heuristics may be affected by proxies, caching, shared hosting, or application-specific behavior; manually verify before reporting."
        ),
        finding_type=norm_finding_type,
        classification=norm_classification,
        verification_status=norm_status,
        owasp=f"{owasp_id}:{OWASP_VERSION} {owasp_name}",
        owasp_id=owasp_id,
        owasp_name=owasp_name,
        owasp_version=OWASP_VERSION,
        wstg_id=wstg_id,
        cwe=cwe or map_category_to_cwe(f"{title} {category}"),
        cve=cve,
        cpe=cpe,
        cvss=cvss,
        cvss_vector=cvss_vector,
        epss_score=epss_score,
        epss_percentile=epss_percentile,
        cisa_kev=cisa_kev,
        confidence=norm_confidence,
        impact=redact_sensitive_data(resolved_impact),
        status=norm_status,
        scope=norm_scope,
        security_control=security_control,
        validated=validated,
        remediation_effort=remediation_effort,
        source_modules=sources,
        target=target,
        affected_component=affected_component,
    )
    finding_dict = finding.to_dict()
    finding_dict["remediation_details"] = get_remediation_entry(
        norm_finding_type,
        title=title,
        target=target,
    )
    return finding_dict


def create_module_result(
    module_name: str,
    target: str,
    success: bool = True,
    status: Optional[str] = None,
    data: Optional[Dict[str, Any]] = None,
    findings: Optional[List[Dict[str, Any]]] = None,
    errors: Optional[List[str]] = None,
    warnings: Optional[List[str]] = None,
    execution_time_seconds: float = 0.0,
) -> Dict[str, Any]:
    """Helper factory function to create a standard module result dictionary."""
    if not status:
        if not success and not data:
            mod_status = ModuleStatus.FAILED.value
        elif errors or not success:
            mod_status = ModuleStatus.WARNING.value
        else:
            mod_status = ModuleStatus.SUCCESS.value
    else:
        mod_status = str(status).upper()
        if mod_status not in ModuleStatus.__members__:
            mod_status = ModuleStatus.SUCCESS.value

    result = ModuleResult(
        success=success,
        module_name=module_name,
        target=target,
        status=mod_status,
        data=data or {},
        findings=findings or [],
        errors=errors or [],
        warnings=warnings or [],
        execution_time_seconds=round(execution_time_seconds, 3),
    )
    return result.to_dict()


def create_safe_session(
    timeout: Optional[int] = None,
    verify_ssl: Optional[bool] = None,
    custom_headers: Optional[Dict[str, str]] = None,
) -> requests.Session:
    """Create a configured requests Session with security headers, timeout, and custom User-Agent."""
    session = requests.Session()
    session.headers.update(
        {
            "User-Agent": f"Automated-Web-VAPT-Framework/{config.VERSION} (authorized read-only security assessment)",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Connection": "close",
        }
    )

    if custom_headers:
        session.headers.update(custom_headers)

    session.verify = config.VERIFY_SSL if verify_ssl is None else verify_ssl
    session.max_redirects = config.MAX_REDIRECTS
    _active_profile, active_stop_event = active_request_context()
    session.vapt_stop_event = active_stop_event

    return session


def diagnose_request_exception(e: Exception, url: str) -> str:
    """Classify connection and request exceptions into clear, human-readable diagnostics."""
    if isinstance(e, requests.exceptions.SSLError):
        return f"TLS/SSL handshake failure for {url}: {e}"
    if isinstance(e, requests.exceptions.ConnectTimeout):
        return f"Connection timed out while connecting to {url}"
    if isinstance(e, requests.exceptions.ReadTimeout):
        return f"Read timed out waiting for server response from {url}"
    if isinstance(e, requests.exceptions.TooManyRedirects):
        return f"Too many redirects encountered while requesting {url}"
    if isinstance(e, requests.exceptions.ConnectionError):
        err_str = str(e).lower()
        if "refused" in err_str or "10061" in err_str:
            return f"Connection refused: No service is listening on port at {url}"
        if any(kw in err_str for kw in ("name or service not known", "getaddrinfo failed", "nodename nor servname")):
            return f"DNS resolution failed for {url}: Hostname cannot be resolved"
        return f"Network connection failed to {url}: {e}"
    if isinstance(e, requests.exceptions.HTTPError):
        return f"HTTP protocol error for {url}: {e}"
    return f"HTTP request failed for {url}: {e}"


def safe_request(
    method: str,
    url: str,
    session: Optional[requests.Session] = None,
    timeout: Optional[Any] = None,
    **kwargs: Any,
) -> Optional[requests.Response]:
    """Execute a safe HTTP request with standardized exception handling, diagnostics, and timeouts."""
    method_upper = method.upper()
    if method_upper not in {"GET", "HEAD", "OPTIONS", "TRACE"}:
        raise ValueError(f"Read-only assessment request method is not permitted: {method_upper}")
    req_session = session or create_safe_session()
    req_timeout = timeout if timeout is not None else (config.CONNECT_TIMEOUT, config.READ_TIMEOUT)
    active_profile, active_stop_event = active_request_context()
    stop_event = getattr(req_session, "vapt_stop_event", None) or active_stop_event

    try:
        guard_request(url, active_profile, stop_event)
        wait_for_request(active_profile, stop_event)
        kwargs["allow_redirects"] = False
        response = req_session.request(
            method=method_upper,
            url=url,
            timeout=req_timeout,
            **kwargs,
        )
        setattr(req_session, "last_error", None)
        setattr(req_session, "last_exception", None)
        return response
    except requests.exceptions.RequestException as e:
        diag = diagnose_request_exception(e, url)
        setattr(req_session, "last_error", diag)
        setattr(req_session, "last_exception", e)
        logger = get_logger("safe_request")
        logger.debug("HTTP request failed: %s", redact_sensitive_data(diag))
        return None


def safe_request_with_diagnostics(
    method: str,
    url: str,
    session: Optional[requests.Session] = None,
    timeout: Optional[Any] = None,
    **kwargs: Any,
) -> Tuple[Optional[requests.Response], Optional[str]]:
    """Execute safe request and return both (response, diagnostic_error_string)."""
    req_session = session or create_safe_session()
    resp = safe_request(method=method, url=url, session=req_session, timeout=timeout, **kwargs)
    err = getattr(req_session, "last_error", None)
    return resp, err

