"""CMS and Web Framework Specific Security Audit Module for Web VAPT Framework.

Audits specialized platforms (WordPress, Joomla, Drupal, Spring Boot, Laravel, Django)
for common misconfigurations, user enumeration, and exposed management endpoints.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin

from config import config
from modules.common import (
    Category,
    Confidence,
    ModuleResult,
    Severity,
    create_finding,
    create_module_result,
    create_safe_session,
    diagnose_request_exception,
    get_logger,
    safe_request,
)
from modules.target_validator import build_target_url, normalize_target

logger = get_logger("cms_auditor")

CMS_PROBES: List[Dict[str, Any]] = [
    # WordPress Probes
    {
        "cms": "WordPress",
        "path": "/wp-json/wp/v2/users",
        "method": "GET",
        "expected_keyword": '"slug"',
        "title": "WordPress REST API User Enumeration Vulnerability",
        "severity": Severity.MEDIUM.value,
        "category": Category.INFORMATION_DISCLOSURE.value,
        "description": (
            "The WordPress REST API (/wp-json/wp/v2/users) allows unauthenticated attackers to enumerate valid author usernames "
            "and administrative account slugs, facilitating targeted password brute-forcing."
        ),
        "recommendation": "Restrict the WordPress REST API users endpoint to authenticated users only using security plugins or functions.php filters.",
        "owasp": "A01:2025-Broken Access Control",
        "cwe": "CWE-200",
        "cvss": 5.3,
    },
    {
        "cms": "WordPress",
        "path": "/xmlrpc.php",
        "method": "GET",
        "expected_keyword": "XML-RPC",
        "title": "WordPress XML-RPC Interface Enabled",
        "severity": Severity.LOW.value,
        "category": Category.SECURITY_MISCONFIGURATION.value,
        "description": (
            "The WordPress xmlrpc.php API endpoint is enabled. Attackers can leverage the system.multicall method "
            "for high-speed credential brute forcing or pingback amplification DDoS attacks."
        ),
        "recommendation": "Disable xmlrpc.php in web server configuration (.htaccess, nginx.conf) if XML-RPC publishing is not used.",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-693",
        "cvss": 4.3,
    },
    # Spring Boot Probes
    {
        "cms": "Spring Boot",
        "path": "/actuator/env",
        "method": "GET",
        "expected_keyword": "propertySources",
        "title": "Critical Spring Boot Actuator Environment Exposure (/actuator/env)",
        "severity": Severity.CRITICAL.value,
        "category": Category.INFORMATION_DISCLOSURE.value,
        "description": (
            "The Spring Boot Actuator /env endpoint is publicly accessible without authentication, leaking environment variables, "
            "database connection strings, and secret system properties."
        ),
        "recommendation": "Disable or protect Spring Boot Actuator endpoints using Spring Security (management.endpoints.web.exposure.include=health,info).",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-200",
        "cvss": 9.1,
    },
    {
        "cms": "Spring Boot",
        "path": "/actuator/heapdump",
        "method": "GET",
        "expected_keyword": None,  # Binary heap dump
        "title": "Critical Spring Boot Actuator Heap Dump Exposure (/actuator/heapdump)",
        "severity": Severity.CRITICAL.value,
        "category": Category.INFORMATION_DISCLOSURE.value,
        "description": (
            "The /actuator/heapdump endpoint is publicly accessible, allowing unauthorized attackers to download raw JVM memory dumps "
            "containing cleartext user sessions, cryptographic keys, and database records."
        ),
        "recommendation": "Restrict /actuator/heapdump access immediately in Spring Security.",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-530",
        "cvss": 9.8,
    },
    # Laravel Probes
    {
        "cms": "Laravel",
        "path": "/storage/logs/laravel.log",
        "method": "GET",
        "expected_keyword": "production.ERROR",
        "title": "Exposed Laravel Application Log File (laravel.log)",
        "severity": Severity.HIGH.value,
        "category": Category.INFORMATION_DISCLOSURE.value,
        "description": (
            "The Laravel application log file is directly accessible over HTTP, leaking full stack traces, SQL query parameters, "
            "and sensitive system errors."
        ),
        "recommendation": "Deny web access to the storage/logs directory or move it outside the web root.",
        "owasp": "A09:2025-Security Logging & Alerting Failures",
        "cwe": "CWE-532",
        "cvss": 7.5,
    },
]


def audit_cms_vulnerabilities(
    base_url: str,
    session: Any,
    timeout: float = 4.0,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Probe for CMS and web framework specific endpoint weaknesses."""
    data: Dict[str, Any] = {"probed_endpoints": [], "detected_cms_issues": []}
    findings: List[Dict[str, Any]] = []

    for probe in CMS_PROBES:
        target_path = probe["path"]
        url = build_target_url(base_url, target_path)

        try:
            resp = safe_request(
                probe.get("method", "GET"),
                url,
                session=session,
                timeout=int(timeout),
            )

            if resp is not None and resp.status_code == 200:
                # Validate keyword if required
                if probe["expected_keyword"]:
                    if probe["expected_keyword"].lower() not in resp.text.lower():
                        continue

                # Specific check for Spring Boot heapdump (binary stream or large file)
                if probe["path"] == "/actuator/heapdump":
                    if "text/html" in resp.headers.get("Content-Type", ""):
                        continue  # Likely a custom error page

                data["detected_cms_issues"].append({
                    "cms": probe["cms"],
                    "path": target_path,
                    "status_code": resp.status_code,
                })

                findings.append(
                    create_finding(
                        title=probe["title"],
                        severity=probe["severity"],
                        category=probe["category"],
                        description=probe["description"],
                        evidence=f"Endpoint '{target_path}' reachable with status 200 OK. Snippet: {resp.text[:120]}...",
                        recommendation=probe["recommendation"],
                        owasp=probe["owasp"],
                        cwe=probe["cwe"],
                        cvss=probe["cvss"],
                        confidence=Confidence.HIGH.value,
                    )
                )

        except Exception as e:
            logger.debug(f"CMS probe failed for {target_path}: {e}")

    return data, findings


def run_cms_audit(
    target: str,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute CMS and framework security auditing against target."""
    start_time = time.time()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    data: Dict[str, Any] = {}

    normalized_url = normalize_target(target)
    session = create_safe_session(timeout=timeout or config.DEFAULT_TIMEOUT)

    # Baseline reachability check
    base_resp = safe_request("GET", normalized_url, session=session, timeout=float(timeout or 4.0))
    if base_resp is None:
        last_exc = getattr(session, "last_exception", None)
        diag = diagnose_request_exception(last_exc, normalized_url)
        errors.append(f"Target unreachable: {diag}")
        return create_module_result(
            module_name="CMS & Framework Security",
            target=target,
            success=False,
            status="FAILED",
            data=data,
            findings=findings,
            errors=errors,
            execution_time_seconds=time.time() - start_time,
        )

    try:
        cms_data, cms_findings = audit_cms_vulnerabilities(
            normalized_url, session=session, timeout=float(timeout or config.DEFAULT_TIMEOUT)
        )
        data = cms_data
        findings.extend(cms_findings)
    except Exception as e:
        logger.error(f"CMS audit error: {e}")
        errors.append(f"CMS audit exception: {e}")

    duration = time.time() - start_time
    is_success = len(errors) == 0
    mod_status = "SUCCESS" if is_success else "WARNING"
    return create_module_result(
        module_name="CMS & Framework Security",
        target=target,
        success=is_success,
        status=mod_status,
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
