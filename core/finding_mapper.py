"""Taxonomy mapping engine for OWASP Top 10:2025, CWE IDs, and CVSS v3.1 ratings."""

from __future__ import annotations

from typing import Dict, Optional, Tuple

from core.owasp import OWASP_2025_CATEGORIES, OWASP_VERSION, map_finding_to_owasp

OWASP_2025_MAPPING: Dict[str, str] = {
    code: f"{code}:{OWASP_VERSION} {name}"
    for code, name in OWASP_2025_CATEGORIES.items()
}

CWE_DEFINITIONS: Dict[str, str] = {
    "CWE-16": "Configuration",
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    "CWE-79": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    "CWE-89": "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
    "CWE-287": "Improper Authentication",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-326": "Inadequate Encryption Strength",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-384": "Session Fixation",
    "CWE-548": "Exposure of Information Through Directory Listing",
    "CWE-614": "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
    "CWE-693": "Protection Mechanism Failure",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-942": "Permissive Cross-Domain Policy with Untrusted Domains (CORS)",
    "CWE-1004": "Sensitive Cookie Without 'HttpOnly' Flag",
    "CWE-1021": "Improper Restriction of Rendered UI Layers or Frames (Clickjacking)",
    "CWE-1035": "1035 - Vulnerable Third Party Component",
    "CWE-1275": "Sensitive Cookie with Improper SameSite Attribute",
    "CWE-1384": "Improper Handling of Extreme Physical Conditions / Reputation Blacklist",
}


OWASP_WSTG_MAPPING: Dict[str, str] = {
    "WSTG-INFO-01": "Conduct Search Engine Discovery Reconnaissance for Information Leakage",
    "WSTG-INFO-02": "Fingerprint Web Server",
    "WSTG-INFO-05": "Review Webpage Content for Information Leakage",
    "WSTG-INFO-08": "Fingerprint Web Application Framework",
    "WSTG-CONF-01": "Test Network Infrastructure Configuration",
    "WSTG-CONF-04": "Review Old Backup and Unreferenced Files for Sensitive Information",
    "WSTG-CONF-07": "Test HTTP Strict Transport Security",
    "WSTG-CONF-08": "Test RIA Cross Domain Policy (CORS)",
    "WSTG-CRYP-01": "Testing for Weak SSL/TLS Ciphers",
    "WSTG-CRYP-03": "Testing for Sensitive Information Sent via Unencrypted Channels",
    "WSTG-SESS-02": "Testing for Cookies Attributes",
    "WSTG-INPV-01": "Testing for Reflected Cross Site Scripting",
    "WSTG-INPV-05": "Testing for SQL Injection",
    "WSTG-ATHN-01": "Testing for Credentials Transported over an Encrypted Channel",
    "WSTG-BUSL-01": "Test Business Logic Data Validation",
    "WSTG-APIT-01": "Testing REST and GraphQL API Security Controls",
}

SECURITY_CONTROLS_SPEC: Dict[str, str] = {
    "HSTS": "Transport Layer Security & HSTS Header Enforcement",
    "CSP": "Content Security Policy (CSP) Directives",
    "X_FRAME_OPTIONS": "UI Redressing / Frame Busting Protection",
    "COOKIE_FLAGS": "HTTPOnly, Secure, and SameSite Cookie Directives",
    "TLS_ENCRYPTION": "Modern TLS 1.2+ Cryptographic Protocol & Strong Cipher Suites",
    "INPUT_VALIDATION": "Parameterized Queries & Context-Aware Output Encoding",
    "WAF_PERIMETER": "Layer 7 Web Application Firewall & Rate Limiting",
    "SRI_INTEGRITY": "Subresource Integrity (SRI) Cryptographic Hash Validation",
    "API_AUTH": "Bearer Token / JWT Validation and Scope Authorization",
    "EMAIL_AUTHENTICATION": "SPF, DKIM, and DMARC Email Anti-Spoofing Records",
}


def map_category_to_wstg(category_or_title: str) -> str:
    """Map finding metadata to specific OWASP WSTG v4.2 test identifiers."""
    t = category_or_title.lower()
    if "ssl" in t or "tls" in t or "cipher" in t or "crypto" in t:
        return "WSTG-CRYP-01"
    if "hsts" in t or "cleartext" in t:
        return "WSTG-CONF-07"
    if "cookie" in t or "samesite" in t or "httponly" in t:
        return "WSTG-SESS-02"
    if "cors" in t:
        return "WSTG-CONF-08"
    if "header" in t or "frame-options" in t or "content-type-options" in t or "csp" in t:
        return "WSTG-CONF-01"
    if "sql" in t or "injection" in t:
        return "WSTG-INPV-05"
    if "xss" in t or "cross-site scripting" in t:
        return "WSTG-INPV-01"
    if "directory" in t or "traversal" in t or "backup" in t or "content discovery" in t:
        return "WSTG-CONF-04"
    if "api" in t or "graphql" in t or "swagger" in t or "openapi" in t:
        return "WSTG-APIT-01"
    if "fingerprint" in t or "recon" in t or "server" in t:
        return "WSTG-INFO-02"
    if "email" in t or "spf" in t or "dmarc" in t:
        return "WSTG-CONF-01"
    return "WSTG-CONF-01"


def map_category_to_control(category_or_title: str) -> str:
    """Infer the primary defensive security control for a finding."""
    t = category_or_title.lower()
    if "hsts" in t:
        return SECURITY_CONTROLS_SPEC["HSTS"]
    if "csp" in t or "content security policy" in t:
        return SECURITY_CONTROLS_SPEC["CSP"]
    if "frame" in t or "clickjacking" in t:
        return SECURITY_CONTROLS_SPEC["X_FRAME_OPTIONS"]
    if "cookie" in t or "httponly" in t or "samesite" in t:
        return SECURITY_CONTROLS_SPEC["COOKIE_FLAGS"]
    if "ssl" in t or "tls" in t or "cipher" in t:
        return SECURITY_CONTROLS_SPEC["TLS_ENCRYPTION"]
    if "sql" in t or "injection" in t or "xss" in t:
        return SECURITY_CONTROLS_SPEC["INPUT_VALIDATION"]
    if "waf" in t:
        return SECURITY_CONTROLS_SPEC["WAF_PERIMETER"]
    if "sri" in t or "integrity" in t:
        return SECURITY_CONTROLS_SPEC["SRI_INTEGRITY"]
    if "api" in t or "jwt" in t or "auth" in t:
        return SECURITY_CONTROLS_SPEC["API_AUTH"]
    if "spf" in t or "dmarc" in t or "email" in t:
        return SECURITY_CONTROLS_SPEC["EMAIL_AUTHENTICATION"]
    return "Application Security Hardening & Principle of Least Privilege"


def map_category_to_owasp(category_or_title: str) -> str:
    """Infer the closest OWASP Top 10:2025 category from finding metadata."""
    category_id, category_name = map_finding_to_owasp(category_or_title)
    return f"{category_id}:{OWASP_VERSION} {category_name}"


def map_category_to_cwe(title_or_category: str) -> Optional[str]:
    """Infer the most applicable CWE identifier from finding title or category."""
    t = title_or_category.lower()
    if "sql injection" in t:
        return "CWE-89"
    if "cross-site scripting" in t or "xss" in t:
        return "CWE-79"
    if "path traversal" in t or "directory traversal" in t:
        return "CWE-22"
    if "clickjacking" in t or "frame-options" in t:
        return "CWE-1021"
    if "httponly" in t:
        return "CWE-1004"
    if "secure flag" in t or "secure attribute" in t:
        return "CWE-614"
    if "samesite" in t:
        return "CWE-1275"
    if "content-type-options" in t or "nosniff" in t:
        return "CWE-693"
    if "csp" in t or "content security policy" in t:
        return "CWE-693"
    if "cors" in t:
        return "CWE-942"
    if "cleartext" in t or "hsts" in t or "ssl" in t or "tls" in t:
        return "CWE-319"
    if "directory listing" in t or "exposed" in t or "sensitive file" in t:
        return "CWE-548"
    if "secret" in t or "api key" in t or "token" in t:
        return "CWE-798"
    if "cve" in t or "outdated" in t:
        return "CWE-1035"
    if "threat intelligence" in t or "blacklist" in t or "reputation" in t:
        return "CWE-1384"
    if "access control" in t or "authorization" in t or "idor" in t:
        return "CWE-284"
    if "authentication" in t or "login" in t:
        return "CWE-287"
    if "logging" in t or "monitoring" in t:
        return "CWE-778"
    if "exception" in t or "stack trace" in t:
        return "CWE-755"
    if "csrf" in t:
        return "CWE-352"
    if "information disclosure" in t or "sensitive file" in t or "secret" in t or "api key" in t:
        return "CWE-200"
    if any(term in t for term in ("header", "misconfiguration", "configuration", "waf")):
        return "CWE-16"
    return None


def cvss_to_severity(score: Optional[float]) -> str:
    """Convert numerical CVSS v3.1 score to qualitative severity rating."""
    if score is None:
        return "INFO"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score >= 0.1:
        return "LOW"
    return "INFO"

