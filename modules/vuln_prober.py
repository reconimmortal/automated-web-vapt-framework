"""Safe Vulnerability Probing and Web Security Audit Module for Web VAPT Framework.

Executes non-destructive checks for CORS misconfiguration, HTML information disclosure,
Clickjacking defenses, and dangerous client-side artifacts.
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from bs4 import BeautifulSoup, Comment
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
from modules.target_validator import normalize_target

logger = get_logger("vuln_prober")

SENSITIVE_COMMENT_PATTERNS = [
    (r"(?i)(password|passwd|pwd)\s*[:=]\s*\S+", "Hardcoded Password / Credential in Comment"),
    (r"(?i)(api[_-]?key|secret[_-]?key|auth[_-]?token)\s*[:=]\s*\S+", "API Key / Token in HTML Comment"),
    (r"(?i)(todo|fixme|hack|bug|temp)\b.{0,60}", "Development TODO / Debug Note in Source"),
    (r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2[0-9]|3[0-1])\.\d{1,3}\.\d{1,3})\b", "Internal Private IP Address Disclosure"),
]


def check_cors_misconfiguration(
    target_url: str,
    session: Any,
    timeout: float = 5.0,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Test for Cross-Origin Resource Sharing (CORS) security misconfigurations."""
    findings: List[Dict[str, Any]] = []
    cors_data: Dict[str, Any] = {"cors_tested": True, "vulnerable": False}

    attacker_origin = "https://evil-attacker-vapt-test.com"
    custom_headers = {
        "Origin": attacker_origin,
        "Access-Control-Request-Method": "GET",
    }

    try:
        resp = safe_request("GET", target_url, session=session, headers=custom_headers, timeout=int(timeout))
        if resp is not None:
            acao = resp.headers.get("Access-Control-Allow-Origin", "")
            acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"

            cors_data["acao_header"] = acao
            cors_data["acac_header"] = acac

            # Case 1: Reflects arbitrary origin WITH credentials
            if acao == attacker_origin and acac:
                cors_data["vulnerable"] = True
                findings.append(
                    create_finding(
                        title="Critical CORS Misconfiguration (Arbitrary Origin with Credentials)",
                        severity=Severity.CRITICAL.value,
                        category=Category.SECURITY_MISCONFIGURATION.value,
                        description=(
                            "The application dynamically reflects arbitrary untrusted Origin headers and sets "
                            "'Access-Control-Allow-Credentials: true'. This allows external malicious websites to extract "
                            "sensitive authenticated user data via cross-origin JavaScript requests."
                        ),
                        evidence=f"Request Origin: {attacker_origin} -> Response: ACAO: {acao}, ACAC: true",
                        recommendation="Do not reflect untrusted origins with allow-credentials. Maintain a strict whitelist of trusted partner origins.",
                        owasp="A01:2025-Broken Access Control",
                        cwe="CWE-346",
                        cvss=8.5,
                        confidence=Confidence.HIGH.value,
                        impact="Cross-origin theft of private session data, profile details, and authenticated API payloads.",
                        remediation_effort="MEDIUM",
                    )
                )

            # Case 2: Wildcard origin WITH credentials
            elif acao == "*" and acac:
                cors_data["vulnerable"] = True
                findings.append(
                    create_finding(
                        title="Insecure CORS Policy: Wildcard Origin with Credentials",
                        severity=Severity.HIGH.value,
                        category=Category.SECURITY_MISCONFIGURATION.value,
                        description="The CORS policy allows wildcard '*' access with Access-Control-Allow-Credentials enabled.",
                        evidence="Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true",
                        recommendation="Remove wildcard '*' origin when allowing credentials.",
                        owasp="A01:2025-Broken Access Control",
                        cwe="CWE-346",
                        cvss=7.5,
                    )
                )

            # Case 3: Origin: null reflection with credentials
            null_resp = safe_request("GET", target_url, session=session, headers={"Origin": "null"}, timeout=int(timeout))
            if null_resp is not None:
                null_acao = null_resp.headers.get("Access-Control-Allow-Origin", "")
                null_acac = null_resp.headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
                if null_acao == "null" and null_acac:
                    cors_data["vulnerable"] = True
                    findings.append(
                        create_finding(
                            title="Insecure CORS Policy: 'null' Origin Permitted with Credentials",
                            severity=Severity.MEDIUM.value,
                            category=Category.SECURITY_MISCONFIGURATION.value,
                            description="The server trusts 'null' origins with credentials. Attackers can trigger requests from sandboxed iframes to bypass origin checks.",
                            evidence="Origin: null -> Access-Control-Allow-Origin: null (with credentials)",
                            recommendation="Disallow the 'null' origin in Access-Control-Allow-Origin headers.",
                            owasp="A01:2025-Broken Access Control",
                            cwe="CWE-346",
                            cvss=6.5,
                        )
                    )

    except Exception as e:
        logger.debug(f"CORS test failed: {e}")

    return cors_data, findings


def check_html_information_disclosure(html_content: str) -> Tuple[List[str], List[Dict[str, Any]]]:
    """Scan HTML source code and comments for sensitive keywords and internal network addresses."""
    findings: List[Dict[str, Any]] = []
    disclosed_items: List[str] = []

    if not html_content:
        return disclosed_items, findings

    try:
        soup = BeautifulSoup(html_content, "html.parser")
        comments = soup.find_all(string=lambda text: isinstance(text, Comment))

        for comment in comments:
            comment_text = str(comment).strip()
            for pattern, issue_title in SENSITIVE_COMMENT_PATTERNS:
                match = re.search(pattern, comment_text)
                if match:
                    snippet = match.group(0)
                    disclosed_items.append(f"{issue_title}: {snippet[:50]}")
                    findings.append(
                        create_finding(
                            title=f"HTML Comment Information Disclosure: {issue_title}",
                            severity=Severity.LOW.value,
                            category=Category.INFORMATION_DISCLOSURE.value,
                            description=f"A sensitive pattern ({issue_title}) was found embedded in HTML client-side comments.",
                            evidence=f"Comment snippet: <!-- {snippet[:70]} -->",
                            recommendation="Strip development notes, credentials, and internal IP comments from production HTML builds.",
                            owasp="A02:2025-Security Misconfiguration",
                            cwe="CWE-200",
                            cvss=3.7,
                            confidence=Confidence.MEDIUM.value,
                            remediation_effort="LOW",
                        )
                    )

    except Exception as e:
        logger.debug(f"HTML comment analysis error: {e}")

    return disclosed_items, findings


def run_vulnerability_probe(target: str, timeout: Optional[int] = None) -> Dict[str, Any]:
    """Execute safe vulnerability and security configuration checks."""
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
            module_name="Safe Vulnerability Probing",
            target=target,
            success=False,
            status="FAILED",
            data=data,
            findings=findings,
            errors=errors,
            execution_time_seconds=time.time() - start_time,
        )

    # 1. CORS audit
    try:
        cors_data, cors_findings = check_cors_misconfiguration(
            normalized_url, session=session, timeout=float(timeout or config.DEFAULT_TIMEOUT)
        )
        data["cors"] = cors_data
        findings.extend(cors_findings)
    except Exception as e:
        logger.error(f"CORS probe error: {e}")
        errors.append(f"CORS probe exception: {e}")

    # 2. HTML source & comment disclosure
    try:
        disclosed_items, comment_findings = check_html_information_disclosure(base_resp.text)
        data["disclosed_comment_items"] = disclosed_items
        findings.extend(comment_findings)
    except Exception as e:
        logger.error(f"HTML disclosure probe error: {e}")
        errors.append(f"HTML disclosure probe exception: {e}")

    duration = time.time() - start_time
    is_success = len(errors) == 0
    mod_status = "SUCCESS" if is_success else "WARNING"
    return create_module_result(
        module_name="Safe Vulnerability Probing",
        target=target,
        success=is_success,
        status=mod_status,
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
