"""Security Headers and Cookie Security Audit Module for Web VAPT Framework.

Audits HTTP response headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
Referrer-Policy, Permissions-Policy) and session cookie attributes (Secure, HttpOnly, SameSite).
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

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

logger = get_logger("headers_cookies")

# Expected Security Headers and their recommendations
SECURITY_HEADERS_SPEC = {
    "Strict-Transport-Security": {
        "title": "Missing HTTP Strict Transport Security (HSTS) Header",
        "severity": Severity.MEDIUM.value,
        "description": "Strict-Transport-Security was not observed on the sampled HTTPS response. The control may be applied on other routes or at an upstream proxy.",
        "recommendation": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload' to all HTTPS responses.",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-523",
        "cvss": 5.4,
    },
    "Content-Security-Policy": {
        "title": "Missing Content Security Policy (CSP) Header",
        "severity": Severity.MEDIUM.value,
        "description": "Content-Security-Policy was not observed on the sampled response. This does not establish that the application is vulnerable to script or data injection.",
        "recommendation": "Implement a strong Content-Security-Policy specifying trusted sources for scripts, styles, frames, and objects.",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-693",
        "cvss": 6.1,
    },
    "X-Frame-Options": {
        "title": "Missing X-Frame-Options Header (Clickjacking Risk)",
        "severity": Severity.MEDIUM.value,
        "description": "Neither X-Frame-Options nor CSP frame-ancestors was observed on the sampled response; framing protections may be configured elsewhere.",
        "recommendation": "Set 'X-Frame-Options: DENY' or 'X-Frame-Options: SAMEORIGIN' on all web responses.",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-1021",
        "cvss": 5.4,
    },
    "X-Content-Type-Options": {
        "title": "Missing X-Content-Type-Options Header",
        "severity": Severity.LOW.value,
        "description": "X-Content-Type-Options was not observed on the sampled response. Whether MIME sniffing creates risk depends on the served content and browser behavior.",
        "recommendation": "Add 'X-Content-Type-Options: nosniff' to all HTTP responses.",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-693",
        "cvss": 3.7,
    },
    "Referrer-Policy": {
        "title": "Missing or Insecure Referrer-Policy Header",
        "severity": Severity.LOW.value,
        "description": "Referrer-Policy was not observed or appeared permissive on the sampled response. Exposure depends on URL contents and browser behavior.",
        "recommendation": "Configure 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-116",
        "cvss": 3.1,
    },
    "Permissions-Policy": {
        "title": "Missing Permissions-Policy Header",
        "severity": Severity.INFO.value,
        "description": "Permissions-Policy was not observed on the sampled response; this alone does not demonstrate access to sensitive browser features.",
        "recommendation": "Define a Permissions-Policy header restricting unused browser hardware features (e.g. 'geolocation=(), microphone=(), camera=()').",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-693",
        "cvss": 2.0,
    },
}


from core.models import HeaderStatus


def audit_headers(headers: Dict[str, str], is_https: bool) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Audit HTTP response headers against security best practices with full HeaderStatus lifecycle."""
    findings: List[Dict[str, Any]] = []
    header_status: Dict[str, Any] = {}
    headers_lower = {k.lower(): (k, v) for k, v in headers.items()}

    # 1. HSTS (Only relevant if HTTPS)
    if is_https:
        if "strict-transport-security" in headers_lower:
            orig_key, val = headers_lower["strict-transport-security"]
            header_status["Strict-Transport-Security"] = {
                "status": HeaderStatus.PRESENT.value,
                "present": True,
                "value": val,
            }
            if "max-age" in val.lower():
                try:
                    parts = val.split(";")
                    for p in parts:
                        if "max-age" in p.lower():
                            age = int(p.split("=")[1].strip())
                            if age < 15552000:  # Less than 180 days
                                findings.append(
                                    create_finding(
                                        title="Suboptimal HSTS max-age Duration",
                                        severity=Severity.LOW.value,
                                        category=Category.SECURITY_HEADERS.value,
                                        description=f"The HSTS max-age is set to {age} seconds, which is less than the recommended 180 days (15,552,000s).",
                                        evidence=f"Strict-Transport-Security: {val}",
                                        recommendation="Increase HSTS max-age to at least 31536000 seconds (1 year) and add includeSubDomains.",
                                        owasp="A02:2025-Security Misconfiguration",
                                        cwe="CWE-523",
                                        cvss=3.7,
                                        impact="A shortened HSTS lifetime reduces the duration of browser-enforced transport security protection against downgrade attacks.",
                                    )
                                )
                except Exception:
                    pass
        else:
            header_status["Strict-Transport-Security"] = {
                "status": HeaderStatus.MISSING.value,
                "present": False,
                "value": None,
            }
            spec = SECURITY_HEADERS_SPEC["Strict-Transport-Security"]
            findings.append(
                create_finding(
                    title=spec["title"],
                    severity=spec["severity"],
                    category=Category.SECURITY_HEADERS.value,
                    description=spec["description"],
                    evidence="Header 'Strict-Transport-Security' was not present in HTTP response.",
                    recommendation=spec["recommendation"],
                    owasp=spec["owasp"],
                    cwe=spec["cwe"],
                    cvss=spec["cvss"],
                    confidence=Confidence.MEDIUM.value,
                    impact="Without HSTS, browsers may remain susceptible to protocol downgrade or SSL-stripping scenarios under appropriate network attack conditions.",
                )
            )
    else:
        header_status["Strict-Transport-Security"] = {
            "status": HeaderStatus.NOT_APPLICABLE.value,
            "present": False,
            "value": None,
            "reason": "Target uses plain HTTP scheme",
        }

    # 2. CSP
    csp_present = False
    csp_val = ""
    for h in ("content-security-policy", "content-security-policy-report-only"):
        if h in headers_lower:
            orig_key, csp_val = headers_lower[h]
            csp_present = True
            header_status["Content-Security-Policy"] = {
                "status": HeaderStatus.PRESENT.value,
                "present": True,
                "value": csp_val,
            }
            break

    if not csp_present:
        header_status["Content-Security-Policy"] = {
            "status": HeaderStatus.MISSING.value,
            "present": False,
            "value": None,
        }
        spec = SECURITY_HEADERS_SPEC["Content-Security-Policy"]
        findings.append(
            create_finding(
                title=spec["title"],
                severity=spec["severity"],
                category=Category.SECURITY_HEADERS.value,
                description=spec["description"],
                evidence="Header 'Content-Security-Policy' was not present in HTTP response.",
                recommendation=spec["recommendation"],
                owasp=spec["owasp"],
                cwe=spec["cwe"],
                cvss=spec["cvss"],
                    confidence=Confidence.MEDIUM.value,
                impact="Without an effective Content-Security-Policy, browser-side mitigation against certain script injection and content-injection scenarios is reduced.",
            )
        )
    else:
        # Check unsafe-inline or unsafe-eval in script-src
        if "'unsafe-inline'" in csp_val and "nonce-" not in csp_val and "sha256-" not in csp_val:
            findings.append(
                create_finding(
                    title="CSP Policy Contains 'unsafe-inline' Directive",
                    severity=Severity.LOW.value,
                    category=Category.SECURITY_HEADERS.value,
                    description="The Content-Security-Policy allows 'unsafe-inline', significantly weakening XSS mitigation.",
                    evidence=f"CSP value: {csp_val[:120]}...",
                    recommendation="Remove 'unsafe-inline' from script-src and style-src. Use cryptographic nonces or hashes.",
                    owasp="A02:2025-Security Misconfiguration",
                    cwe="CWE-693",
                    cvss=3.7,
                    impact="Allowing 'unsafe-inline' scripts degrades CSP effectiveness by permitting direct execution of injected inline JavaScript payloads.",
                )
            )

    # 3. X-Frame-Options
    has_frame_ancestors = csp_present and "frame-ancestors" in csp_val
    if "x-frame-options" in headers_lower:
        orig_key, val = headers_lower["x-frame-options"]
        header_status["X-Frame-Options"] = {
            "status": HeaderStatus.PRESENT.value,
            "present": True,
            "value": val,
        }
    elif not has_frame_ancestors:
        header_status["X-Frame-Options"] = {
            "status": HeaderStatus.MISSING.value,
            "present": False,
            "value": None,
        }
        spec = SECURITY_HEADERS_SPEC["X-Frame-Options"]
        findings.append(
            create_finding(
                title=spec["title"],
                severity=spec["severity"],
                category=Category.SECURITY_HEADERS.value,
                description=spec["description"],
                evidence="Neither 'X-Frame-Options' header nor CSP 'frame-ancestors' was found.",
                recommendation=spec["recommendation"],
                owasp=spec["owasp"],
                cwe=spec["cwe"],
                cvss=spec["cvss"],
                    confidence=Confidence.MEDIUM.value,
                impact="Without framing protections, the web application interface may be rendered within an adversarial iframe, exposing users to UI redressing (clickjacking) attacks.",
            )
        )
    else:
        header_status["X-Frame-Options"] = {
            "status": HeaderStatus.PRESENT.value,
            "present": True,
            "value": "Covered via CSP frame-ancestors",
        }

    # 4. X-Content-Type-Options
    if "x-content-type-options" in headers_lower:
        orig_key, val = headers_lower["x-content-type-options"]
        is_nosniff = val.strip().lower() == "nosniff"
        header_status["X-Content-Type-Options"] = {
            "status": HeaderStatus.PRESENT.value if is_nosniff else HeaderStatus.INVALID.value,
            "present": True,
            "value": val,
        }
        if not is_nosniff:
            findings.append(
                create_finding(
                    title="Misconfigured X-Content-Type-Options Header",
                    severity=Severity.LOW.value,
                    category=Category.SECURITY_HEADERS.value,
                    description=f"The X-Content-Type-Options header is set to '{val}' instead of 'nosniff'.",
                    evidence=f"X-Content-Type-Options: {val}",
                    recommendation="Set 'X-Content-Type-Options: nosniff'.",
                    owasp="A02:2025-Security Misconfiguration",
                    cwe="CWE-693",
                    cvss=3.1,
                    impact="Without the 'nosniff' directive, certain web browsers may attempt MIME sniffing, potentially executing non-executable assets as script.",
                )
            )
    else:
        header_status["X-Content-Type-Options"] = {
            "status": HeaderStatus.MISSING.value,
            "present": False,
            "value": None,
        }
        spec = SECURITY_HEADERS_SPEC["X-Content-Type-Options"]
        findings.append(
            create_finding(
                title=spec["title"],
                severity=spec["severity"],
                category=Category.SECURITY_HEADERS.value,
                description=spec["description"],
                evidence="Header 'X-Content-Type-Options' was not present.",
                recommendation=spec["recommendation"],
                owasp=spec["owasp"],
                cwe=spec["cwe"],
                cvss=spec["cvss"],
                    confidence=Confidence.MEDIUM.value,
                impact="Without the 'nosniff' directive, certain web browsers may attempt MIME sniffing, potentially executing non-executable assets as script.",
            )
        )

    # 5. Referrer-Policy
    if "referrer-policy" in headers_lower:
        orig_key, val = headers_lower["referrer-policy"]
        header_status["Referrer-Policy"] = {
            "status": HeaderStatus.PRESENT.value,
            "present": True,
            "value": val,
        }
    else:
        header_status["Referrer-Policy"] = {
            "status": HeaderStatus.MISSING.value,
            "present": False,
            "value": None,
        }
        spec = SECURITY_HEADERS_SPEC["Referrer-Policy"]
        findings.append(
            create_finding(
                title=spec["title"],
                severity=spec["severity"],
                category=Category.SECURITY_HEADERS.value,
                description=spec["description"],
                evidence="Header 'Referrer-Policy' was not present.",
                recommendation=spec["recommendation"],
                owasp=spec["owasp"],
                cwe=spec["cwe"],
                cvss=spec["cvss"],
                    confidence=Confidence.MEDIUM.value,
                impact="Sensitive URL information may be disclosed to other origins depending on browser behavior and application URL structure.",
            )
        )

    # 6. Permissions-Policy
    if "permissions-policy" in headers_lower or "feature-policy" in headers_lower:
        key = "permissions-policy" if "permissions-policy" in headers_lower else "feature-policy"
        header_status["Permissions-Policy"] = {
            "status": HeaderStatus.PRESENT.value,
            "present": True,
            "value": headers_lower[key][1],
        }
    else:
        header_status["Permissions-Policy"] = {
            "status": HeaderStatus.MISSING.value,
            "present": False,
            "value": None,
        }
        spec = SECURITY_HEADERS_SPEC["Permissions-Policy"]
        findings.append(
            create_finding(
                title=spec["title"],
                severity=spec["severity"],
                category=Category.SECURITY_HEADERS.value,
                description=spec["description"],
                evidence="Header 'Permissions-Policy' was not present.",
                recommendation=spec["recommendation"],
                owasp=spec["owasp"],
                cwe=spec["cwe"],
                cvss=spec["cvss"],
                    confidence=Confidence.MEDIUM.value,
                impact="Without a Permissions-Policy header, browser hardware and platform features are not explicitly restricted for embedded frames and origins.",
            )
        )

    return header_status, findings


def audit_cookies(cookies: Any, raw_set_cookies: List[str], is_https: bool) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Audit response cookies for Secure, HttpOnly, and SameSite flags."""
    cookie_list: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    for raw_cookie in raw_set_cookies:
        parts = [p.strip() for p in raw_cookie.split(";")]
        if not parts:
            continue

        name_val = parts[0].split("=", 1)
        c_name = name_val[0].strip()
        c_val = name_val[1].strip() if len(name_val) > 1 else ""

        attributes = [p.lower() for p in parts[1:]]
        has_secure = any(a == "secure" for a in attributes)
        has_httponly = any(a == "httponly" for a in attributes)
        samesite_val = None
        for a in attributes:
            if a.startswith("samesite"):
                samesite_parts = a.split("=", 1)
                samesite_val = samesite_parts[1].capitalize() if len(samesite_parts) > 1 else "Lax"

        c_meta = {
            "name": c_name,
            "secure": has_secure,
            "httponly": has_httponly,
            "samesite": samesite_val or "None",
        }
        cookie_list.append(c_meta)

        # Check Secure flag
        if is_https and not has_secure:
            findings.append(
                create_finding(
                    title=f"Cookie '{c_name}' Missing 'Secure' Flag",
                    severity=Severity.MEDIUM.value,
                    category=Category.COOKIE_SECURITY.value,
                    description=f"The sampled Set-Cookie response for '{c_name}' did not include the Secure attribute. Whether this cookie is sent over HTTP depends on its scope and deployment behavior.",
                    evidence=f"Set-Cookie: {raw_cookie[:100]}",
                    recommendation=f"Add the 'Secure' flag to cookie '{c_name}'.",
                    owasp="A02:2025-Security Misconfiguration",
                    cwe="CWE-614",
                    cvss=5.3,
                    confidence=Confidence.MEDIUM.value,
                )
            )

        # Check HttpOnly flag
        if not has_httponly:
            findings.append(
                create_finding(
                    title=f"Cookie '{c_name}' Missing 'HttpOnly' Flag",
                    severity=Severity.MEDIUM.value,
                    category=Category.COOKIE_SECURITY.value,
                    description=f"The sampled Set-Cookie response for '{c_name}' did not include HttpOnly. This indicates browser JavaScript may access it, but impact depends on the cookie's purpose and application behavior.",
                    evidence=f"Set-Cookie: {raw_cookie[:100]}",
                    recommendation=f"Add the 'HttpOnly' flag to cookie '{c_name}'.",
                    owasp="A02:2025-Security Misconfiguration",
                    cwe="CWE-1004",
                    cvss=5.3,
                    confidence=Confidence.MEDIUM.value,
                )
            )

        # Check SameSite attribute
        if not samesite_val or samesite_val.lower() == "none":
            if not has_secure:
                findings.append(
                    create_finding(
                        title=f"Cookie '{c_name}' Missing 'SameSite' Attribute",
                        severity=Severity.LOW.value,
                        category=Category.COOKIE_SECURITY.value,
                        description=f"The sampled Set-Cookie response for '{c_name}' did not include a restrictive SameSite attribute. This observation alone does not establish a CSRF vulnerability.",
                        evidence=f"Set-Cookie: {raw_cookie[:100]}",
                        recommendation=f"Set 'SameSite=Lax' or 'SameSite=Strict' for cookie '{c_name}'.",
                        owasp="A01:2025-Broken Access Control",
                        cwe="CWE-1275",
                        cvss=3.7,
                        confidence=Confidence.MEDIUM.value,
                    )
                )

    return cookie_list, findings


def run_headers_and_cookies_audit(target: str, timeout: Optional[int] = None) -> Dict[str, Any]:
    """Execute complete security headers and cookie analysis with strict failure isolation."""
    start_time = time.time()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    data: Dict[str, Any] = {}

    normalized_url = normalize_target(target)
    is_https = normalized_url.startswith("https://")
    session = create_safe_session(timeout=timeout or config.DEFAULT_TIMEOUT)

    try:
        resp = safe_request("GET", normalized_url, session=session, timeout=timeout or config.DEFAULT_TIMEOUT)
        status_code: Optional[int] = None
        if resp is not None:
            try:
                status_code = int(resp.status_code)
            except (TypeError, ValueError):
                status_code = 200

        if resp is not None and status_code is not None and status_code < 500:
            # Audit headers on reliable response
            hdr_status, hdr_findings = audit_headers(dict(resp.headers), is_https=is_https)
            data["headers"] = hdr_status
            data["response_status_code"] = status_code
            findings.extend(hdr_findings)

            # Raw Set-Cookie headers
            raw_cookies = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp, "raw") and hasattr(resp.raw, "headers") else []
            if not raw_cookies and "set-cookie" in resp.headers:
                raw_cookies = [resp.headers["set-cookie"]]

            cookie_list, cookie_findings = audit_cookies(resp.cookies, raw_cookies, is_https=is_https)
            data["cookies"] = cookie_list
            findings.extend(cookie_findings)
        elif resp is not None and status_code is not None and status_code >= 500:
            # Server error response (500, 502, 503, 504) - headers cannot be reliably evaluated
            errors.append(
                f"Target responded with server error HTTP {status_code}. "
                "Security headers cannot be reliably evaluated and are marked UNVERIFIED."
            )
            data["response_status_code"] = status_code
            data["headers"] = {
                hdr: {"status": HeaderStatus.UNVERIFIED.value, "present": False, "value": None}
                for hdr in SECURITY_HEADERS_SPEC.keys()
            }
            data["cookies"] = []
        else:
            # Request timed out or network connection refused
            diag_err = getattr(session, "last_error", None) or f"HTTP request to {normalized_url} failed to connect or timed out."
            errors.append(diag_err)
            data["headers"] = {
                hdr: {"status": HeaderStatus.UNVERIFIED.value, "present": False, "value": None}
                for hdr in SECURITY_HEADERS_SPEC.keys()
            }
            data["cookies"] = []
    except Exception as e:
        logger.error(f"Headers/Cookies audit error: {e}")
        errors.append(f"Header audit exception: {e}")
        data["headers"] = {
            hdr: {"status": HeaderStatus.UNVERIFIED.value, "present": False, "value": None}
            for hdr in SECURITY_HEADERS_SPEC.keys()
        }

    duration = time.time() - start_time
    is_success = len(errors) == 0 and bool(data.get("response_status_code", 0) < 500)
    mod_status = "SUCCESS" if is_success else ("WARNING" if data.get("response_status_code") else "FAILED")
    return create_module_result(
        module_name="Security Headers & Cookies",
        target=target,
        success=is_success,
        status=mod_status,
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
