"""Passive and read-only HTTP method configuration checks."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple

from config import config
from modules.common import (
    Category,
    Confidence,
    FindingStatus,
    FindingType,
    Severity,
    create_finding,
    create_module_result,
    create_safe_session,
    get_logger,
    safe_request,
)
from modules.target_validator import normalize_target

logger = get_logger("http_methods")
READ_ONLY_METHODS = ("GET", "HEAD", "TRACE")


def audit_http_methods(
    target_url: str,
    session: Optional[Any] = None,
    timeout: float = 5.0,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Inspect advertised methods and send only read-only HTTP requests."""
    data: Dict[str, Any] = {"supported_methods": [], "method_statuses": {}}
    findings: List[Dict[str, Any]] = []
    req_session = session or create_safe_session(timeout=int(timeout))

    options_resp = safe_request("OPTIONS", target_url, session=req_session, timeout=int(timeout))
    allowed_from_options: List[str] = []
    if options_resp is not None:
        data["method_statuses"]["OPTIONS"] = options_resp.status_code
        allow_hdr = options_resp.headers.get("Allow", "") or options_resp.headers.get("Public", "")
        if allow_hdr:
            allowed_from_options = [method.strip().upper() for method in allow_hdr.split(",") if method.strip()]
            data["allowed_header"] = allowed_from_options

    for method in READ_ONLY_METHODS:
        headers = {"X-VAPT-Trace-Test": "VAPTCrossSiteTracingTest"} if method == "TRACE" else None
        response = safe_request(
            method,
            target_url,
            session=req_session,
            timeout=min(int(timeout or 3), 4),
            headers=headers,
        )
        if response is None:
            continue

        data["method_statuses"][method] = response.status_code
        if response.status_code not in (405, 501, 400, 403, 404):
            data["supported_methods"].append(method)

        if method == "TRACE" and response.status_code == 200 and (
            "VAPTCrossSiteTracingTest" in response.text
            or "message/http" in response.headers.get("Content-Type", "").lower()
        ):
            findings.append(
                create_finding(
                    title="HTTP TRACE Method Enabled",
                    severity=Severity.INFO.value,
                    finding_type=FindingType.OBSERVATION.value,
                    category=Category.HTTP_METHODS.value,
                    description="The server accepted a read-only TRACE request and returned a trace-style response.",
                    evidence=f"TRACE {target_url} returned HTTP 200 with a trace-style response.",
                    recommendation="Disable TRACE unless it is required for operations, and assess the configuration manually.",
                    cwe="CWE-693",
                    cvss=0.0,
                    confidence=Confidence.MEDIUM.value,
                    status=FindingStatus.OBSERVED.value,
                )
            )

    all_allowed = sorted(set(data["supported_methods"] + allowed_from_options))
    data["all_detected_methods"] = all_allowed
    dangerous_verbs = [method for method in all_allowed if method in ("PUT", "DELETE", "CONNECT")]
    if dangerous_verbs:
        findings.append(
            create_finding(
                title="Potentially Dangerous HTTP Methods Advertised",
                severity=Severity.INFO.value,
                finding_type=FindingType.OBSERVATION.value,
                category=Category.HTTP_METHODS.value,
                description=(
                    "The server advertised methods that can permit state changes. The scanner did not send these methods; "
                    "the advertisement alone does not establish that the methods are enabled or exploitable."
                ),
                evidence=f"Allow/Public response header advertised: {', '.join(dangerous_verbs)}.",
                recommendation="Review the server and application configuration and disable unused state-changing methods.",
                cwe="CWE-650",
                cvss=0.0,
                confidence=Confidence.LOW.value,
                status=FindingStatus.OBSERVED.value,
            )
        )
    return data, findings


def run_http_methods_audit(target: str, timeout: Optional[int] = None) -> Dict[str, Any]:
    """Execute the read-only HTTP Methods audit."""
    start_time = time.time()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    data: Dict[str, Any] = {}

    normalized_url = normalize_target(target)
    session = create_safe_session(timeout=timeout or config.DEFAULT_TIMEOUT)
    try:
        data, findings = audit_http_methods(
            normalized_url,
            session=session,
            timeout=float(timeout or config.DEFAULT_TIMEOUT),
        )
    except Exception as exc:
        logger.error("HTTP methods audit error: %s", exc)
        errors.append(f"HTTP methods audit exception: {exc}")

    duration = time.time() - start_time
    is_success = bool(data.get("method_statuses"))
    if not is_success and not errors:
        errors.append(getattr(session, "last_error", None) or f"HTTP requests to {normalized_url} failed or timed out.")

    return create_module_result(
        module_name="HTTP Method Security",
        target=target,
        success=is_success,
        status="SUCCESS" if is_success and not errors else "FAILED" if not is_success else "WARNING",
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
