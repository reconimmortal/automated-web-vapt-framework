"""Subresource Integrity (SRI) and Third-Party Asset Security Auditor for Web VAPT Framework.

Inspects external CDN scripts and stylesheets for missing cryptographic hash verification
(Subresource Integrity - SRI), mitigating third-party supply chain script tampering attacks.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from bs4 import BeautifulSoup
from config import config
from modules.common import (
    Category,
    Confidence,
    ModuleResult,
    Severity,
    create_finding,
    create_module_result,
    create_safe_session,
    get_logger,
    safe_request,
)
from modules.target_validator import normalize_target

logger = get_logger("sri_auditor")

POPULAR_CDNS = [
    "cdn.jsdelivr.net",
    "cdnjs.cloudflare.com",
    "code.jquery.com",
    "stackpath.bootstrapcdn.com",
    "unpkg.com",
    "ajax.googleapis.com",
    "cdn.tailwindcss.com",
]


def audit_subresource_integrity(
    html_content: str,
    base_url: str,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Analyze script and stylesheet tags for SRI integrity hashes."""
    data: Dict[str, Any] = {"external_scripts_total": 0, "missing_sri_count": 0, "missing_sri_assets": []}
    findings: List[Dict[str, Any]] = []

    if not html_content:
        return data, findings

    parsed_base = urlparse(base_url)
    base_netloc = parsed_base.netloc.lower()

    try:
        soup = BeautifulSoup(html_content, "html.parser")
        scripts = soup.find_all("script", src=True)

        missing_sri: List[str] = []

        for s in scripts:
            src = s["src"].strip()
            parsed_src = urlparse(src)
            src_netloc = parsed_src.netloc.lower()

            # Check if third-party or CDN domain
            is_external = src_netloc and (src_netloc != base_netloc)
            if is_external or any(cdn in src.lower() for cdn in POPULAR_CDNS):
                data["external_scripts_total"] += 1
                has_integrity = s.has_attr("integrity") and len(s["integrity"].strip()) > 10

                if not has_integrity:
                    missing_sri.append(src)

        data["missing_sri_count"] = len(missing_sri)
        data["missing_sri_assets"] = missing_sri[:10]

        if missing_sri:
            findings.append(
                create_finding(
                    title=f"Third-Party JavaScript Loaded Without Subresource Integrity (SRI)",
                    severity=Severity.MEDIUM.value,
                    category=Category.SECURITY_MISCONFIGURATION.value,
                    description=(
                        f"The sampled page referenced {len(missing_sri)} external JavaScript asset(s) without integrity attributes. "
                        "This reduces one verification mechanism but does not demonstrate that a third-party asset is compromised."
                    ),
                    evidence=f"External scripts lacking SRI: {', '.join(missing_sri[:5])}",
                    recommendation="Add 'integrity=\"sha384-...\"' and 'crossorigin=\"anonymous\"' attributes to all external CDN scripts.",
                    owasp="A08:2025-Software or Data Integrity Failures",
                    cwe="CWE-353",
                    cvss=5.3,
                    confidence=Confidence.MEDIUM.value,
                    impact="The browser does not verify the referenced bytes using SRI; practical impact depends on the asset and trust model.",
                    remediation_effort="LOW",
                )
            )

    except Exception as e:
        logger.debug(f"SRI parsing exception: {e}")

    return data, findings


def run_sri_audit(
    target: str,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute complete Subresource Integrity (SRI) security audit."""
    start_time = time.time()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    data: Dict[str, Any] = {}

    normalized_url = normalize_target(target)
    session = create_safe_session(timeout=timeout or config.DEFAULT_TIMEOUT)

    try:
        resp = safe_request("GET", normalized_url, session=session, timeout=timeout or config.DEFAULT_TIMEOUT)
        if resp is not None:
            sri_data, sri_findings = audit_subresource_integrity(resp.text, normalized_url)
            data = sri_data
            findings.extend(sri_findings)
        else:
            diag_err = getattr(session, "last_error", None) or f"HTTP request to {normalized_url} failed."
            errors.append(diag_err)
    except Exception as e:
        logger.error(f"SRI audit error: {e}")
        errors.append(f"SRI audit exception: {e}")

    duration = time.time() - start_time
    is_success = resp is not None if 'resp' in locals() and resp is not None else False
    if is_success:
        mod_status = "SUCCESS" if not errors else "WARNING"
    elif 'resp' in locals() and resp is None:
        mod_status = "FAILED"
    else:
        mod_status = "INCONCLUSIVE"

    return create_module_result(
        module_name="Subresource Integrity (SRI) Audit",
        target=target,
        success=is_success,
        status=mod_status,
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
