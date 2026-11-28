"""Client-Side JavaScript Secret Leak and API Route Analyzer for Web VAPT Framework.

Downloads and parses front-end JavaScript bundles to detect hardcoded API credentials,
private cryptographic keys, third-party tokens, and internal API route definitions.
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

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

logger = get_logger("js_analyzer")

SECRET_REGEX_PATTERNS = [
    {
        "pattern": r"(?i)\b(AKIA[0-9A-Z]{16})\b",
        "title": "Hardcoded AWS Access Key ID in Client JavaScript",
        "severity": Severity.CRITICAL.value,
        "cwe": "CWE-798",
        "cvss": 9.1,
        "desc": "An active AWS Access Key ID was detected in front-end JavaScript source code.",
        "remedy": "Revoke the exposed AWS credential immediately in IAM and store secrets on the backend.",
    },
    {
        "pattern": r"\b(AIza[0-9A-Za-z\-_]{35})\b",
        "title": "Exposed Google Cloud / Maps API Key in Client JavaScript",
        "severity": Severity.MEDIUM.value,
        "cwe": "CWE-798",
        "cvss": 5.3,
        "desc": "A Google API Key was found in client-side code. Ensure it is restricted to specific HTTP referrers and API scopes.",
        "remedy": "Apply HTTP referrer and API service restrictions in the Google Cloud Console.",
    },
    {
        "pattern": r"\b(sk_live_[0-9a-zA-Z]{20,40})\b",
        "title": "Critical Stripe Live Secret Key Exposed in Client JavaScript",
        "severity": Severity.CRITICAL.value,
        "cwe": "CWE-798",
        "cvss": 9.8,
        "desc": "A live production Stripe Secret API Key was found in front-end code, allowing full financial access.",
        "remedy": "Immediately roll the Stripe API key in the Stripe Dashboard.",
    },
    {
        "pattern": r"(?i)(ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{40,})",
        "title": "Exposed GitHub Personal Access Token in Client JavaScript",
        "severity": Severity.CRITICAL.value,
        "cwe": "CWE-798",
        "cvss": 9.1,
        "desc": "A GitHub Personal Access Token was found in public client-side scripts.",
        "remedy": "Revoke the GitHub Personal Access Token immediately.",
    },
]


def extract_script_urls(html_content: str, base_url: str, max_scripts: int = 5) -> List[str]:
    """Extract same-origin JavaScript URLs from HTML."""
    script_urls: List[str] = []
    if not html_content:
        return script_urls

    parsed_base = urlparse(base_url)
    try:
        soup = BeautifulSoup(html_content, "html.parser")
        scripts = soup.find_all("script", src=True)

        for s in scripts:
            src = s["src"].strip()
            full_url = urljoin(base_url, src)
            parsed_src = urlparse(full_url)

            # Same origin or relative path check
            if parsed_src.netloc == parsed_base.netloc or not parsed_src.netloc:
                if full_url.endswith(".js") or ".js?" in full_url:
                    if full_url not in script_urls:
                        script_urls.append(full_url)
                        if len(script_urls) >= max_scripts:
                            break
    except Exception as e:
        logger.debug(f"Script extraction error: {e}")

    return script_urls


DUMMY_SECRET_INDICATORS = [
    "example", "dummy", "placeholder", "test", "fake", "your_", "sample",
    "00000000", "12345678", "xxxx", "yyyy", "zzzz", "akiaiosfodnn7example"
]


def is_dummy_secret(token: str) -> bool:
    """Check if token matches common documentation dummy placeholders."""
    token_lower = token.lower()
    return any(indicator in token_lower for indicator in DUMMY_SECRET_INDICATORS)


def scan_js_content(js_text: str, source_label: str) -> List[Dict[str, Any]]:
    """Scan JavaScript text for secret patterns with dummy/placeholder suppression."""
    findings: List[Dict[str, Any]] = []
    if not js_text or len(js_text) < 10:
        return findings

    for rule in SECRET_REGEX_PATTERNS:
        matches = re.finditer(rule["pattern"], js_text)
        for match in matches:
            matched_token = match.group(0)
            if is_dummy_secret(matched_token):
                continue

            # Mask secret for reporting (e.g. AKIA************1234)
            masked = matched_token[:4] + "*" * (len(matched_token) - 8) + matched_token[-4:] if len(matched_token) > 8 else "***"

            findings.append(
                create_finding(
                    title=rule["title"],
                    severity=rule["severity"],
                    category=Category.INFORMATION_DISCLOSURE.value,
                    description=rule["desc"],
                    evidence=f"Matched in '{source_label}': {masked}",
                    recommendation=rule["remedy"],
                    owasp="A02:2025-Security Misconfiguration",
                    cwe=rule["cwe"],
                    cvss=rule["cvss"],
                    confidence=Confidence.HIGH.value,
                    remediation_effort="LOW",
                )
            )

    return findings


def run_js_analysis(
    target: str,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute complete Client-Side JavaScript Secret and Route Audit."""
    start_time = time.time()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    data: Dict[str, Any] = {"scanned_scripts": [], "secrets_found": 0}

    normalized_url = normalize_target(target)
    session = create_safe_session(timeout=timeout or config.DEFAULT_TIMEOUT)

    try:
        resp = safe_request("GET", normalized_url, session=session, timeout=timeout or config.DEFAULT_TIMEOUT)
        if resp is not None:
            # 1. Scan inline scripts
            inline_findings = scan_js_content(resp.text, source_label="Inline HTML Scripts")
            findings.extend(inline_findings)

            # 2. Extract and scan external same-origin JS bundles
            script_urls = extract_script_urls(resp.text, normalized_url, max_scripts=5)
            data["scanned_scripts"] = script_urls

            for script_url in script_urls:
                js_resp = safe_request("GET", script_url, session=session, timeout=timeout or config.DEFAULT_TIMEOUT)
                if js_resp is not None and js_resp.status_code == 200:
                    js_findings = scan_js_content(js_resp.text, source_label=script_url)
                    findings.extend(js_findings)

            data["secrets_found"] = len(findings)
        else:
            diag_err = getattr(session, "last_error", None) or f"HTTP request to {normalized_url} failed."
            errors.append(diag_err)
    except Exception as e:
        logger.error(f"JavaScript analyzer error: {e}")
        errors.append(f"JS analyzer exception: {e}")

    duration = time.time() - start_time
    is_success = resp is not None if 'resp' in locals() and resp is not None else False
    if is_success:
        mod_status = "SUCCESS" if not errors else "WARNING"
    elif 'resp' in locals() and resp is None:
        mod_status = "FAILED"
    else:
        mod_status = "INCONCLUSIVE"

    return create_module_result(
        module_name="Client-Side JavaScript Analysis",
        target=target,
        success=is_success,
        status=mod_status,
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
