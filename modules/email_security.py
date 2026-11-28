"""Email Security and Domain Anti-Spoofing Audit Module for Web VAPT Framework.

Audits domain SPF (Sender Policy Framework), DMARC (Domain-based Message Authentication),
and MX records to detect email spoofing and phishing risks.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional, Tuple

import dns.resolver
from config import config
from modules.common import (
    Category,
    Confidence,
    FindingScope,
    FindingStatus,
    FindingType,
    ModuleResult,
    Severity,
    create_finding,
    create_module_result,
    get_logger,
)
from modules.target_validator import is_valid_ipv4, parse_target_string

logger = get_logger("email_security")

KNOWN_PLATFORM_DOMAINS = {
    "appspot.com",
    "github.io",
    "herokuapp.com",
    "azurewebsites.net",
    "cloudrun.app",
    "run.app",
    "vercel.app",
    "netlify.app",
    "elasticbeanstalk.com",
    "firebaseapp.com",
    "web.app",
    "pages.dev",
    "workers.dev",
    "onrender.com",
    "gitlab.io",
    "s3.amazonaws.com",
    "amazonaws.com",
    "cloudfront.net",
}

COMMON_TWO_PART_TLDS = {
    "co.uk", "gov.uk", "org.uk", "ac.uk", "net.uk", "me.uk", "plc.uk", "ltd.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
    "co.in", "gov.in", "ac.in", "edu.in", "org.in", "net.in", "res.in", "gen.in",
    "co.nz", "org.nz", "net.nz", "govt.nz", "ac.nz", "school.nz",
    "co.za", "gov.za", "ac.za", "org.za", "net.za",
    "com.br", "org.br", "gov.br", "edu.br",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.sg", "edu.sg", "gov.sg", "net.sg", "org.sg",
    "com.mx", "org.mx", "edu.mx", "gob.mx", "net.mx",
    "co.kr", "ne.kr", "or.kr", "re.kr", "pe.kr", "go.kr",
    "com.tr", "edu.tr", "gov.tr", "org.tr", "net.tr",
    "com.tw", "org.tw", "gov.tw", "edu.tw", "net.tw",
    "com.hk", "org.hk", "gov.hk", "edu.hk", "net.hk",
    "com.my", "org.my", "gov.my", "edu.my", "net.my",
}


def is_platform_domain(domain: str) -> bool:
    """Check if the domain belongs to a known public cloud/PaaS/SaaS platform provider."""
    d = domain.lower().strip(".")
    return any(d == plat or d.endswith(f".{plat}") for plat in KNOWN_PLATFORM_DOMAINS)


def extract_apex_domain(hostname: str) -> str:
    """Extract the apex / organizational domain from a hostname, correctly handling multi-part ccTLDs."""
    parts = hostname.lower().strip(".").split(".")
    if len(parts) <= 2:
        return hostname.lower().strip(".")

    two_part = f"{parts[-2]}.{parts[-1]}"
    if two_part in COMMON_TWO_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])

    return ".".join(parts[-2:])


def classify_domain_scope(domain: str, target_domain: Optional[str] = None) -> str:
    """Classify the scope relationship of a domain relative to the target application."""
    d = domain.lower().strip(".")
    tgt = (target_domain or domain).lower().strip(".")

    if is_platform_domain(d):
        return FindingScope.PLATFORM_DOMAIN.value
    if d == tgt:
        return FindingScope.TARGET_DOMAIN.value
    if tgt.endswith(f".{d}"):
        return FindingScope.PARENT_DOMAIN.value
    return FindingScope.EXTERNAL_INFRASTRUCTURE.value


def query_txt_record(domain: str, prefix: str, resolver: dns.resolver.Resolver) -> Optional[str]:
    """Query a DNS TXT record matching a specific prefix (e.g. 'v=spf1' or 'v=dmarc1')."""
    try:
        answers = resolver.resolve(domain, "TXT")
        for rdata in answers:
            txt_str = "".join([s.decode("utf-8", errors="ignore") if isinstance(s, bytes) else str(s) for s in rdata.strings])
            if txt_str.lower().startswith(prefix.lower()):
                return txt_str
    except Exception:
        pass
    return None


def audit_spf_record(
    hostname: str,
    base_domain_or_resolver: Any = None,
    resolver: Optional[dns.resolver.Resolver] = None,
) -> Tuple[Optional[str], List[Dict[str, Any]]]:
    """Check for SPF TXT records on target hostname and base domain with scope awareness."""
    if isinstance(base_domain_or_resolver, str):
        base_domain = base_domain_or_resolver
        dns_res = resolver or dns.resolver.Resolver()
    elif base_domain_or_resolver is not None:
        base_domain = extract_apex_domain(hostname)
        dns_res = base_domain_or_resolver
    else:
        base_domain = extract_apex_domain(hostname)
        dns_res = resolver or dns.resolver.Resolver()

    findings: List[Dict[str, Any]] = []

    # 1. Check hostname first (if distinct), then base_domain
    spf_record = query_txt_record(hostname, "v=spf1", dns_res)
    target_eval = hostname
    if not spf_record and hostname != base_domain:
        spf_record = query_txt_record(base_domain, "v=spf1", dns_res)
        target_eval = base_domain

    scope = classify_domain_scope(target_eval, target_domain=hostname)
    is_out_of_scope = scope in (
        FindingScope.PLATFORM_DOMAIN.value,
        FindingScope.THIRD_PARTY_DOMAIN.value,
        FindingScope.EXTERNAL_INFRASTRUCTURE.value,
    )

    if not spf_record:
        if is_out_of_scope:
            findings.append(
                create_finding(
                    title=f"SPF Record Not Observed on Shared Platform Domain ({target_eval})",
                    severity=Severity.INFO.value,
                    finding_type=FindingType.OBSERVATION.value,
                    category=Category.SECURITY_MISCONFIGURATION.value,
                    description=(
                        f"Target host '{hostname}' resides on shared platform infrastructure '{target_eval}'. "
                        "Parent platform DNS records are managed externally and not attributable as an application owner vulnerability."
                    ),
                    evidence=f"No TXT record starting with 'v=spf1' on platform domain {target_eval}.",
                    recommendation="No action required if external platform email sending is not utilized.",
                    owasp="A07:2025-Authentication Failures",
                    cwe="CWE-290",
                    cvss=0.0,
                    confidence=Confidence.HIGH.value,
                    status=FindingStatus.OUT_OF_SCOPE.value,
                    scope=scope,
                    impact="External platform infrastructure observation.",
                    remediation_effort="LOW",
                )
            )
        else:
            findings.append(
                create_finding(
                    title="Missing SPF (Sender Policy Framework) DNS Record",
                    severity=Severity.MEDIUM.value,
                    finding_type=FindingType.MISCONFIGURATION.value,
                    category=Category.SECURITY_MISCONFIGURATION.value,
                    description=(
                        f"No SPF TXT record was returned for the target host '{hostname}' or apex '{base_domain}' by this DNS check. "
                        "This is a point-in-time observation and does not by itself prove message spoofing or delivery impact."
                    ),
                    evidence=f"No TXT record starting with 'v=spf1' found on {hostname} or {base_domain}.",
                    recommendation="Add an SPF TXT record specifying authorized outbound mail servers (e.g., 'v=spf1 include:_spf.example.com -all').",
                    owasp="A07:2025-Authentication Failures",
                    cwe="CWE-290",
                    cvss=5.3,
                    confidence=Confidence.MEDIUM.value,
                    status=FindingStatus.CONFIRMED.value,
                    scope=scope,
                    impact="Absence of an SPF policy can reduce protection against unauthorized use of the domain in email-sending scenarios.",
                    remediation_effort="LOW",
                )
            )
    else:
        spf_lower = spf_record.lower()
        if "+all" in spf_lower:
            findings.append(
                create_finding(
                    title="Insecure SPF Record: '+all' Permissive Qualifier Allowed",
                    severity=Severity.INFO.value if is_out_of_scope else Severity.HIGH.value,
                    finding_type=FindingType.OBSERVATION.value if is_out_of_scope else FindingType.MISCONFIGURATION.value,
                    category=Category.SECURITY_MISCONFIGURATION.value,
                    description="The SPF record uses '+all', explicitly authorizing all hosts worldwide to send emails for this domain.",
                    evidence=f"SPF Record on {target_eval}: {spf_record}",
                    recommendation="Change the SPF mechanism from '+all' to '~all' (SoftFail) or '-all' (Fail).",
                    owasp="A07:2025-Authentication Failures",
                    cwe="CWE-290",
                    cvss=7.5 if not is_out_of_scope else 0.0,
                    status=FindingStatus.OUT_OF_SCOPE.value if is_out_of_scope else FindingStatus.CONFIRMED.value,
                    scope=scope,
                )
            )
        elif "?all" in spf_lower:
            findings.append(
                create_finding(
                    title="Permissive SPF Record ('?all' Neutral Policy)",
                    severity=Severity.LOW.value if not is_out_of_scope else Severity.INFO.value,
                    finding_type=FindingType.OBSERVATION.value if is_out_of_scope else FindingType.MISCONFIGURATION.value,
                    category=Category.SECURITY_MISCONFIGURATION.value,
                    description="The SPF record uses '?all' (Neutral), instructing receiving servers not to take enforcement actions against unauthorized senders.",
                    evidence=f"SPF Record on {target_eval}: {spf_record}",
                    recommendation="Upgrade the SPF policy qualifier to '-all' (HardFail) or '~all' (SoftFail).",
                    owasp="A07:2025-Authentication Failures",
                    cwe="CWE-290",
                    cvss=3.7 if not is_out_of_scope else 0.0,
                    status=FindingStatus.OUT_OF_SCOPE.value if is_out_of_scope else FindingStatus.CONFIRMED.value,
                    scope=scope,
                )
            )

    return spf_record, findings


def audit_dmarc_record(
    hostname: str,
    base_domain_or_resolver: Any = None,
    resolver: Optional[dns.resolver.Resolver] = None,
) -> Tuple[Optional[str], List[Dict[str, Any]]]:
    """Check for DMARC TXT records with RFC 7489 parent organizational fallback and scope control."""
    if isinstance(base_domain_or_resolver, str):
        base_domain = base_domain_or_resolver
        dns_res = resolver or dns.resolver.Resolver()
    elif base_domain_or_resolver is not None:
        base_domain = extract_apex_domain(hostname)
        dns_res = base_domain_or_resolver
    else:
        base_domain = extract_apex_domain(hostname)
        dns_res = resolver or dns.resolver.Resolver()

    findings: List[Dict[str, Any]] = []

    dmarc_record = query_txt_record(f"_dmarc.{hostname}", "v=dmarc1", dns_res)
    dmarc_target = f"_dmarc.{hostname}"
    is_inherited = False

    # Fallback to apex domain per RFC 7489
    if not dmarc_record and hostname != base_domain:
        dmarc_record = query_txt_record(f"_dmarc.{base_domain}", "v=dmarc1", dns_res)
        dmarc_target = f"_dmarc.{base_domain}"
        is_inherited = True

    eval_domain = base_domain if is_inherited else hostname
    scope = classify_domain_scope(eval_domain, target_domain=hostname)
    is_out_of_scope = scope in (
        FindingScope.PLATFORM_DOMAIN.value,
        FindingScope.THIRD_PARTY_DOMAIN.value,
        FindingScope.EXTERNAL_INFRASTRUCTURE.value,
    )

    if not dmarc_record:
        if is_out_of_scope:
            findings.append(
                create_finding(
                    title=f"DMARC Policy Not Observed on Platform Domain ({eval_domain})",
                    severity=Severity.INFO.value,
                    finding_type=FindingType.OBSERVATION.value,
                    category=Category.SECURITY_MISCONFIGURATION.value,
                    description=(
                        f"Target host '{hostname}' uses third-party / platform domain '{eval_domain}'. "
                        "DMARC records on platform infrastructure are external and not attributable as an application vulnerability."
                    ),
                    evidence=f"DNS query at {dmarc_target} returned no DMARC record.",
                    recommendation="Configure a custom owned domain if anti-spoofing enforcement is required.",
                    owasp="A07:2025-Authentication Failures",
                    cwe="CWE-290",
                    cvss=0.0,
                    confidence=Confidence.HIGH.value,
                    status=FindingStatus.OUT_OF_SCOPE.value,
                    scope=scope,
                    impact="External infrastructure observation.",
                    remediation_effort="LOW",
                )
            )
        else:
            findings.append(
                create_finding(
                    title="Missing DMARC (Domain-based Message Authentication) Record",
                    severity=Severity.MEDIUM.value,
                    finding_type=FindingType.MISCONFIGURATION.value,
                    category=Category.SECURITY_MISCONFIGURATION.value,
                    description=(
                        f"No DMARC policy was found at '_dmarc.{hostname}' or organizational apex '_dmarc.{base_domain}'. "
                        "The queried names returned no DMARC policy; this does not establish how all receiving systems handle messages."
                    ),
                    evidence=f"DNS queries for TXT records at _dmarc.{hostname} and _dmarc.{base_domain} returned no records.",
                    recommendation="Publish a DMARC record (e.g., 'v=DMARC1; p=reject; rua=mailto:dmarc-reports@domain.com').",
                    owasp="A07:2025-Authentication Failures",
                    cwe="CWE-290",
                    cvss=5.3,
                    confidence=Confidence.MEDIUM.value,
                    status=FindingStatus.CONFIRMED.value,
                    scope=scope,
                    impact="Absence of DMARC reduces the domain owner's ability to request receiver-side enforcement and reporting for email authentication alignment.",
                    remediation_effort="LOW",
                )
            )
    else:
        dmarc_lower = dmarc_record.lower()
        p_match = "p=none" in dmarc_lower
        sp_match = "sp=none" in dmarc_lower

        if is_inherited:
            if "sp=" in dmarc_lower:
                sub_unprotected = "sp=none" in dmarc_lower
            else:
                sub_unprotected = p_match

            if sub_unprotected:
                findings.append(
                    create_finding(
                        title="DMARC Subdomain Policy Configured in Monitoring Mode ('p=none' / 'sp=none')",
                        severity=Severity.INFO.value if is_out_of_scope else Severity.LOW.value,
                        finding_type=FindingType.OBSERVATION.value if is_out_of_scope else FindingType.MISCONFIGURATION.value,
                        category=Category.SECURITY_MISCONFIGURATION.value,
                        description=f"The organizational DMARC policy at '{dmarc_target}' is in monitoring-only mode for subdomains, meaning forged emails from '{hostname}' are not quarantined or rejected.",
                        evidence=f"Inherited DMARC Record from {dmarc_target}: {dmarc_record}",
                        recommendation="Set 'sp=reject' or 'sp=quarantine' in the organizational DMARC record.",
                        owasp="A07:2025-Authentication Failures",
                        cwe="CWE-290",
                        cvss=3.7 if not is_out_of_scope else 0.0,
                        status=FindingStatus.OUT_OF_SCOPE.value if is_out_of_scope else FindingStatus.CONFIRMED.value,
                        scope=scope,
                    )
                )
        else:
            if p_match:
                findings.append(
                    create_finding(
                        title="DMARC Policy Configured in Monitoring Mode ('p=none')",
                        severity=Severity.INFO.value if is_out_of_scope else Severity.LOW.value,
                        finding_type=FindingType.OBSERVATION.value if is_out_of_scope else FindingType.MISCONFIGURATION.value,
                        category=Category.SECURITY_MISCONFIGURATION.value,
                        description="The DMARC policy is set to 'p=none' (monitoring only), meaning forged emails are not quarantined or rejected by receiving mailboxes.",
                        evidence=f"DMARC Record at {dmarc_target}: {dmarc_record}",
                        recommendation="Transition the DMARC policy from 'p=none' to 'p=quarantine' or 'p=reject' for active anti-phishing protection.",
                        owasp="A07:2025-Authentication Failures",
                        cwe="CWE-290",
                        cvss=3.7 if not is_out_of_scope else 0.0,
                        status=FindingStatus.OUT_OF_SCOPE.value if is_out_of_scope else FindingStatus.CONFIRMED.value,
                        scope=scope,
                    )
                )

    return dmarc_record, findings


def run_email_security_audit(
    target: str,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute complete Email Anti-Spoofing and DNS security audit."""
    start_time = time.time()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    data: Dict[str, Any] = {}

    try:
        scheme, hostname, port, path = parse_target_string(target)
    except Exception as e:
        return create_module_result(
            module_name="Email Security & Anti-Spoofing",
            target=target,
            success=False,
            errors=[f"Target parsing failed: {e}"],
            execution_time_seconds=time.time() - start_time,
        )

    if is_valid_ipv4(hostname) or hostname.lower() == "localhost":
        return create_module_result(
            module_name="Email Security & Anti-Spoofing",
            target=target,
            success=True,
            data={"notice": "Email DNS checks skipped for direct IP / localhost targets"},
            findings=[],
            execution_time_seconds=time.time() - start_time,
        )

    base_domain = extract_apex_domain(hostname)
    data["target_hostname"] = hostname
    data["apex_domain"] = base_domain

    resolver = dns.resolver.Resolver()
    resolver.timeout = float(timeout or 2.0)
    resolver.lifetime = float(timeout or 2.0)

    # 1. Audit SPF
    try:
        spf_rec, spf_findings = audit_spf_record(hostname, base_domain, resolver)
        data["spf_record"] = spf_rec
        findings.extend(spf_findings)
    except Exception as e:
        logger.debug(f"SPF audit error: {e}")
        errors.append(f"SPF lookup exception: {e}")

    # 2. Audit DMARC
    try:
        dmarc_rec, dmarc_findings = audit_dmarc_record(hostname, base_domain, resolver)
        data["dmarc_record"] = dmarc_rec
        findings.extend(dmarc_findings)
    except Exception as e:
        logger.debug(f"DMARC audit error: {e}")
        errors.append(f"DMARC lookup exception: {e}")

    # 3. Audit MX
    try:
        mx_answers = resolver.resolve(base_domain, "MX")
        data["mx_records"] = [str(r.exchange) for r in mx_answers]
    except Exception:
        data["mx_records"] = []

    duration = time.time() - start_time
    return create_module_result(
        module_name="Email Security & Anti-Spoofing",
        target=target,
        success=True,
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
