"""OWASP Top 10:2025 taxonomy and first-pass finding classification."""

from __future__ import annotations

from typing import Dict, Tuple

OWASP_VERSION = "2025"

# VERIFY AGAINST OFFICIAL LIST: the official OWASP page was unavailable while
# implementing this fallback. Confirm these exact names at https://owasp.org/Top10/2025/.
OWASP_2025_CATEGORIES: Dict[str, str] = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging & Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}

OWASP_COVERAGE = {
    "A01": {
        "status": "Partial",
        "modules": "API & GraphQL Security; Content & Directory Discovery; CMS & Framework Security",
        "not_checked": "Role- and object-level authorization, tenant isolation, and business-logic workflows.",
    },
    "A02": {
        "status": "Automated",
        "modules": "Security Headers & Cookies; SSL/TLS Configuration; HTTP Method Security; Email Security & Anti-Spoofing; RFC 9116 & Security Policy Audit; Content & Directory Discovery",
        "not_checked": "Application-internal settings, cloud control planes, and configuration requiring authenticated access.",
    },
    "A03": {
        "status": "Partial",
        "modules": "CMS & Framework Security; CVE Correlation & Intelligence; Subresource Integrity (SRI) Audit",
        "not_checked": "Complete dependency inventories, build provenance, package registries, and CI/CD pipeline integrity.",
    },
    "A04": {
        "status": "Partial",
        "modules": "SSL/TLS Configuration; Security Headers & Cookies",
        "not_checked": "Data-at-rest encryption, key management, and cryptographic use inside application code.",
    },
    "A05": {
        "status": "Manual testing required",
        "modules": "No injection payloads are sent; passive response inspection only.",
        "not_checked": "SQL, command, template, and browser-side injection behavior and exploitability.",
    },
    "A06": {
        "status": "Manual testing required",
        "modules": "No automated design or business-logic assessment.",
        "not_checked": "Threat modeling, workflow abuse, authorization assumptions, and business constraints.",
    },
    "A07": {
        "status": "Partial",
        "modules": "Security Headers & Cookies; Email Security; API & GraphQL Security",
        "not_checked": "Login flows, MFA, password reset, session lifecycle, and credential strength.",
    },
    "A08": {
        "status": "Partial",
        "modules": "Subresource Integrity (SRI) Audit; CVE Correlation & Intelligence",
        "not_checked": "Software signing, artifact provenance, deserialization, and update-chain validation.",
    },
    "A09": {
        "status": "Manual testing required",
        "modules": "No access to application or infrastructure logs.",
        "not_checked": "Log completeness, alerting rules, detection coverage, and incident response.",
    },
    "A10": {
        "status": "Partial",
        "modules": "Security Headers & Cookies; API & GraphQL Security; Safe Vulnerability Probing",
        "not_checked": "Fault injection, resource exhaustion, and application-specific exception handling.",
    },
}


def map_finding_to_owasp(title_or_category: str) -> Tuple[str, str]:
    """Map an observed finding to the closest 2025 category; this is not a completeness claim."""
    text = (title_or_category or "").lower()

    if any(term in text for term in ("idor", "access control", "authorization", "cors", "graphql", "api documentation", "api-docs")):
        category_id = "A01"
    elif any(term in text for term in ("cve", "outdated", "vulnerable component", "dependency", "third-party", "sri", "integrity")):
        category_id = "A03" if "cve" in text or "outdated" in text or "component" in text else "A08"
    elif any(term in text for term in ("ssl", "tls", "cipher", "certificate", "crypto", "cleartext", "https")):
        category_id = "A04"
    elif any(term in text for term in ("sql injection", "xss", "cross-site scripting", "injection", "command injection")):
        category_id = "A05"
    elif any(term in text for term in ("business logic", "insecure design")):
        category_id = "A06"
    elif any(term in text for term in ("authentication", "login", "password", "session", "cookie")):
        category_id = "A07"
    elif any(term in text for term in ("logging", "monitoring", "alerting", "audit log")):
        category_id = "A09"
    elif any(term in text for term in ("exception", "stack trace", "error handling", "failure handling")):
        category_id = "A10"
    else:
        category_id = "A02"

    return category_id, OWASP_2025_CATEGORIES[category_id]
