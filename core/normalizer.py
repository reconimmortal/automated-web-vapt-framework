"""Central normalization, validation, and quarantine pipeline for findings."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from core.confidence import evaluate_confidence
from core.deduplication import generate_finding_fingerprint
from core.finding_mapper import map_category_to_cwe
from core.models import (
    Confidence,
    FindingScope,
    FindingStatus,
    FindingType,
    RemediationStatus,
    Severity,
)
from core.owasp import OWASP_VERSION, map_finding_to_owasp
from core.redaction import redact_sensitive_data
from core.remediation import get_remediation_entry


def resolve_finding_impact(
    title: str,
    category: str,
    finding_type: str = "VULNERABILITY",
    custom_impact: Optional[str] = None,
) -> str:
    """Resolve specific, high-quality technical impact text, avoiding generic placeholders."""
    if custom_impact and custom_impact.strip() and custom_impact.strip() != "Potential security compromise or information disclosure.":
        return custom_impact.strip()

    t = title.lower()
    c = category.lower()
    ft = str(finding_type).upper()

    # 1. IP Reputation Clean
    if "reputation clean" in t or ("threat intelligence" in c and "clean" in t):
        return (
            "No current blocklist match was identified by the configured threat "
            "intelligence sources. This is a positive observation and does not "
            "indicate a vulnerability."
        )

    # 2. Security.txt Discovered
    if "security.txt contact policy" in t or ("security.txt" in t and ("discovered" in t or "found" in t)):
        return (
            "The presence of a security.txt contact policy provides a standardized "
            "mechanism for security researchers to report vulnerabilities."
        )

    # 3. Network Port Discovery
    if "port discovery" in t or "open ports" in t:
        return (
            "Exposed services increase the externally reachable attack surface and "
            "should be reviewed against the intended network architecture."
        )

    # 4. HSTS Missing / Weak
    if "strict-transport-security" in t or "hsts" in t:
        if "max-age" in t:
            return (
                "A shortened HSTS lifetime reduces the duration of browser-enforced transport "
                "security protection against downgrade attacks."
            )
        return (
            "Without HSTS, browsers may remain susceptible to protocol downgrade "
            "or SSL-stripping scenarios under appropriate network attack conditions."
        )

    # 5. CSP Missing / Weak
    if "content security policy" in t or "csp" in t:
        if "unsafe-inline" in t:
            return (
                "Allowing 'unsafe-inline' scripts degrades CSP effectiveness by permitting "
                "direct execution of injected inline JavaScript payloads."
            )
        return (
            "Without an effective Content-Security-Policy, browser-side mitigation "
            "against certain script injection and content-injection scenarios is "
            "reduced."
        )

    # 6. Referrer-Policy Missing
    if "referrer-policy" in t:
        return (
            "Sensitive URL information may be disclosed to other origins depending "
            "on browser behavior and application URL structure."
        )

    # 7. X-Frame-Options Missing / Clickjacking
    if "x-frame-options" in t or "clickjacking" in t:
        return (
            "Without framing protections, the web application interface may be rendered "
            "within an adversarial iframe, exposing users to UI redressing (clickjacking) attacks."
        )

    # 8. X-Content-Type-Options Missing
    if "content-type-options" in t or "nosniff" in t:
        return (
            "Without the 'nosniff' directive, certain web browsers may attempt MIME sniffing, "
            "potentially executing non-executable assets as script."
        )

    # 9. Permissions-Policy Missing
    if "permissions-policy" in t or "feature-policy" in t:
        return (
            "Without a Permissions-Policy header, browser hardware and platform features "
            "are not explicitly restricted for embedded frames and origins."
        )

    # 10. API Documentation Exposed
    if "api documentation" in t or "swagger" in t or "openapi" in t or "/api-docs" in t:
        return (
            "Exposed interactive API documentation can reveal endpoint structure and "
            "increase reconnaissance value. Exposure alone does not prove an authorization bypass."
        )

    # 11. SPF Missing / Permissive
    if "spf" in t or "sender policy framework" in t:
        if "+all" in t or "permissive" in t or "?all" in t:
            return (
                "A permissive SPF policy reduces recipient mail servers' ability to "
                "reliably reject unauthorized email senders."
            )
        return (
            "Absence of an SPF policy can reduce protection against unauthorized use of "
            "the domain in email-sending scenarios."
        )

    # 12. DMARC Missing / Monitoring
    if "dmarc" in t:
        if "p=none" in t or "monitoring" in t or "sp=none" in t:
            return (
                "Configuring DMARC in monitoring mode (p=none) allows reporting but does not "
                "instruct recipient mail servers to enforce rejection of unaligned emails."
            )
        return (
            "Absence of DMARC reduces the domain owner's ability to request receiver-side "
            "enforcement and reporting for email authentication alignment."
        )

    # 13. WAF Missing / Detected
    if "waf" in t or "web application firewall" in t:
        if "detected" in t:
            return (
                "The active Web Application Firewall provides edge filtering and defense-in-depth "
                "against automated vulnerability exploitation."
            )
        return (
            "Without an identified application-layer filtering control, the target may have "
            "reduced defense-in-depth against automated application-layer traffic. This observation "
            "does not by itself demonstrate an exploitable vulnerability."
        )

    # 14. HTTP Methods (PUT / DELETE / TRACE)
    if "http put" in t or "put method" in t:
        if ft == "INCONCLUSIVE" or "potentially" in t:
            return (
                "The HTTP PUT method responded with a success status code during automated probing, "
                "but non-destructive testing did not confirm arbitrary resource modification or state change."
            )
        return "Unrestricted HTTP PUT capabilities permit arbitrary file creation or modification on the web server."

    if "http delete" in t or "delete method" in t:
        if ft == "INCONCLUSIVE" or "potentially" in t:
            return (
                "The HTTP DELETE method responded with a success status code during automated probing, "
                "but non-destructive testing did not confirm resource deletion."
            )
        return "Unrestricted HTTP DELETE capabilities permit unauthorized resource deletion."

    if "trace" in t or "xst" in t:
        return (
            "Enabling the HTTP TRACE method allows reflective header inspection and can facilitate "
            "Cross-Site Tracing (XST) attacks to expose session credentials."
        )

    # 15. Cookies Missing Flags
    if "cookie" in t:
        if "secure" in t:
            return "Cookies transmitted without the Secure attribute are vulnerable to interception during unencrypted HTTP transit."
        if "httponly" in t:
            return "Cookies lacking the HttpOnly flag can be accessed by client-side scripts, increasing risk of credential exposure via XSS."
        if "samesite" in t:
            return "Cookies without appropriate SameSite restrictions may be sent in cross-site requests, increasing exposure to CSRF attacks."

    # 16. Sensitive File / Content Discovery
    if "sensitive" in t or "exposed" in t or "git" in t or ".env" in t or "backup" in t or "sqlite" in t:
        return "Exposure of sensitive files or administrative resources can disclose proprietary application architecture, credentials, or sensitive business data."

    # 17. GraphQL Introspection
    if "graphql" in t and "introspection" in t:
        return "Enabled GraphQL schema introspection allows unauthenticated users to query full schema definitions, exposing all backend types and queries."

    # 18. Default Category / Type Fallbacks
    if ft in ("INFORMATIONAL", "OBSERVATION"):
        return "Informational observation providing operational visibility into target configuration."
    if ft == "SECURITY_CONTROL_GAP":
        return "Defensive security control gap that reduces layered protection and defense-in-depth."
    if "network" in c:
        return "Exposed network services increase reachable attack surface and require review against access control policies."
    if "ssl" in c or "tls" in c:
        return "Suboptimal cryptographic configurations may weaken transport layer confidentiality under active network inspection."

    return "Configuration or operational observation that should be reviewed to maintain defensive posture."


def normalize_and_validate_finding(
    finding_data: Dict[str, Any],
    source_module: Optional[str] = None,
    target_host: Optional[str] = None,
) -> Dict[str, Any]:
    """Central normalization, evidence enforcement, and false-positive quarantine pipeline.

    Enforces taxonomy integrity, separates errors from vulnerabilities, and attaches stable metadata.
    """
    f = dict(finding_data)

    title = str(f.get("title", "Untitled Security Observation")).strip()
    category = str(f.get("category", "Security Misconfiguration")).strip()
    description = redact_sensitive_data(str(f.get("description", "")).strip())
    evidence = redact_sensitive_data(str(f.get("evidence", "")).strip())
    recommendation = redact_sensitive_data(str(f.get("recommendation", "")).strip())
    severity = str(f.get("severity", Severity.INFO.value)).upper()
    finding_type = str(f.get("classification") or f.get("finding_type", FindingType.VULNERABILITY.value)).upper()
    status = str(f.get("verification_status") or f.get("status", FindingStatus.CONFIRMED.value)).upper()
    scope = str(f.get("scope", FindingScope.TARGET_DOMAIN.value)).upper()
    validated = bool(f.get("validated", True))

    # Normalize enums
    if severity not in Severity.__members__:
        severity = Severity.INFO.value
    if finding_type not in FindingType.__members__:
        finding_type = FindingType.VULNERABILITY.value
    if status not in FindingStatus.__members__:
        status = FindingStatus.CONFIRMED.value
    if scope not in FindingScope.__members__:
        scope = FindingScope.TARGET_DOMAIN.value

    # Source module tracking
    sources = f.get("source_modules", [])
    if isinstance(sources, list):
        if source_module and source_module not in sources:
            sources.append(source_module)
    else:
        sources = [source_module] if source_module else []

    # 1. Scanner & Network Error Guard:
    # Network errors, timeouts, DNS failures, 503s, and TLS handshake failures must NEVER be vulnerabilities
    error_keywords = [
        "timeout", "timed out", "connection refused", "dns resolution failed", "dns failure",
        "scanner exception", "service unavailable", "connection reset", "ssl handshake error",
        "tls handshake failure", "infrastructure error", "unreachable host", "target unreachable",
        "503 service unavailable", "502 bad gateway", "504 gateway timeout", "failed to connect"
    ]
    is_network_failure = any(k in title.lower() or k in description.lower() or k in evidence.lower() for k in error_keywords)
    if is_network_failure:
        if severity in (Severity.HIGH.value, Severity.CRITICAL.value, Severity.MEDIUM.value, Severity.LOW.value):
            severity = Severity.INFO.value
            finding_type = FindingType.INCONCLUSIVE.value
            status = FindingStatus.INCONCLUSIVE.value
            validated = False

    # 2. State-Changing Operation Guard (PUT/DELETE/File upload)
    # HTTP 200/201/204 alone cannot confirm state change without read-back proof
    is_state_change = any(
        k in title.lower() or k in description.lower()
        for k in ["arbitrary file upload", "file creation", "unauthorized deletion", "http put", "http delete"]
    )
    if is_state_change:
        has_readback_proof = (
            "subsequent get" in evidence.lower()
            or "verified via" in evidence.lower()
            or "payload confirmed" in evidence.lower()
        )
        if not has_readback_proof and any(s in evidence.lower() for s in ["status 200", "status 201", "status 204", "returned http"]):
            finding_type = FindingType.INCONCLUSIVE.value
            status = FindingStatus.INCONCLUSIVE.value
            severity = Severity.INFO.value
            validated = False

    # 3. Evidence validation
    verification_status = status
    evidence_missing = not evidence or evidence.lower() in ("n/a", "none", "null", "no evidence")
    if evidence_missing:
        validated = False
        verification_status = FindingStatus.UNVERIFIED.value
        severity = Severity.INFO.value
        finding_type = FindingType.INFORMATIONAL.value
        status = FindingStatus.UNVERIFIED.value

    # 4. Out-of-Scope Rule
    if scope in (FindingScope.PLATFORM_DOMAIN.value, FindingScope.THIRD_PARTY_DOMAIN.value, FindingScope.EXTERNAL_INFRASTRUCTURE.value):
        status = FindingStatus.OUT_OF_SCOPE.value
        finding_type = FindingType.OBSERVATION.value
        validated = True

    # 5. Informational items check
    if severity == Severity.INFO.value and finding_type == FindingType.VULNERABILITY.value:
        finding_type = FindingType.INFORMATIONAL.value

    # Compute Taxonomy Mappings if missing
    owasp_id, owasp_name = map_finding_to_owasp(f"{category} {title}")
    owasp = f"{owasp_id}:{OWASP_VERSION} {owasp_name}"
    cwe = f.get("cwe") or map_category_to_cwe(f"{title} {category}")
    cvss = f.get("cvss")

    # Set default target
    target_val = redact_sensitive_data(f.get("target") or target_host or "")
    confidence_level = f.get("confidence_level")
    if evidence_missing:
        confidence_level = "Informational"
    elif confidence_level not in ("Confirmed", "Likely", "Informational"):
        confidence_level = (
            "Confirmed"
            if str(f.get("confidence", "")).upper() == Confidence.HIGH.value
            and status == FindingStatus.CONFIRMED.value
            else "Likely"
        )

    # Resolve Finding-Specific Impact
    resolved_impact = resolve_finding_impact(
        title=title,
        category=category,
        finding_type=finding_type,
        custom_impact=f.get("impact"),
    )

    # Build draft finding dictionary
    now_iso = datetime.now(timezone.utc).isoformat()
    draft: Dict[str, Any] = {
        "finding_id": f.get("finding_id") or f.get("id"),
        "title": title,
        "severity": severity,
        "finding_type": finding_type,
        "classification": finding_type,
        "category": category,
        "description": description,
        "evidence": evidence,
        "impact": resolved_impact,
        "recommendation": recommendation,
        "remediation_details": get_remediation_entry(
            finding_type,
            title=title,
            target=target_val,
        ),
        "owasp": owasp,
        "owasp_id": owasp_id,
        "owasp_name": owasp_name,
        "owasp_version": OWASP_VERSION,
        "wstg_id": f.get("wstg_id"),
        "cwe": cwe,
        "cve": f.get("cve"),
        "cpe": f.get("cpe"),
        "cvss": cvss,
        "cvss_vector": f.get("cvss_vector"),
        "epss_score": f.get("epss_score"),
        "epss_percentile": f.get("epss_percentile"),
        "cisa_kev": bool(f.get("cisa_kev", False)),
        "security_control": f.get("security_control"),
        "validated": validated,
        "confidence": f.get("confidence"),
        "confidence_level": confidence_level,
        "false_positive_notes": f.get("false_positive_notes") or (
            "Automated heuristics may be affected by proxies, caching, shared hosting, or application-specific behavior; manually verify before reporting."
        ),
        "scope": scope,
        "status": status,
        "verification_status": verification_status,
        "remediation_effort": f.get("remediation_effort", "LOW"),
        "remediation_status": f.get("remediation_status", RemediationStatus.OPEN.value),
        "remediation_notes": f.get("remediation_notes"),
        "target": target_val,
        "url_checked": redact_sensitive_data(f.get("url_checked") or target_val),
        "affected_component": f.get("affected_component") or "",
        "source_modules": sources,
        "first_seen": f.get("first_seen") or now_iso,
        "last_seen": f.get("last_seen") or now_iso,
        "timestamp": f.get("timestamp") or now_iso,
    }

    # Evaluate Confidence Score
    confidence = evaluate_confidence(draft)
    draft["confidence"] = confidence

    # Calculate deterministic fingerprint
    fingerprint = f.get("fingerprint") or generate_finding_fingerprint(draft)
    draft["fingerprint"] = fingerprint

    return draft
