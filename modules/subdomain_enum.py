"""Subdomain Enumeration and Attack Surface Discovery Module for Web VAPT Framework.

Discovers active subdomains, identifies exposed pre-production / staging environments,
and maps organizational DNS attack surface using concurrent DNS resolution.
"""

from __future__ import annotations

import concurrent.futures
import socket
import time
from typing import Any, Dict, List, Optional, Tuple

import dns.resolver
from config import config
from core.engagement import host_is_in_scope
from modules.common import (
    Category,
    Confidence,
    ModuleResult,
    Severity,
    create_finding,
    create_module_result,
    get_logger,
)
from modules.target_validator import is_valid_ipv4, parse_target_string

logger = get_logger("subdomain_enum")

COMMON_SUBDOMAINS = [
    "www", "mail", "api", "dev", "staging", "stage", "test", "admin",
    "portal", "app", "vpn", "auth", "login", "sso", "beta", "demo",
    "cdn", "static", "corp", "internal", "gateway", "remote", "status",
    "dashboard", "panel", "uat", "sandbox", "v1", "v2", "db"
]

DEV_STAGING_KEYWORDS = {"dev", "development", "staging", "stage", "test", "testing", "uat", "sandbox", "beta", "demo"}


def resolve_subdomain(subdomain: str, timeout: float = 1.5) -> Optional[Dict[str, Any]]:
    """Attempt DNS resolution for a single candidate subdomain."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    try:
        answers = resolver.resolve(subdomain, "A")
        ips = [str(r.to_text()) for r in answers]
        if ips:
            return {"subdomain": subdomain, "ips": ips}
    except Exception:
        pass
    return None


def enumerate_subdomains(
    domain: str,
    subdomain_list: Optional[List[str]] = None,
    max_threads: int = 30,
    timeout: float = 1.5,
    scope_profile: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Perform concurrent DNS resolution for a list of subdomains."""
    candidates = subdomain_list or COMMON_SUBDOMAINS
    discovered: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    # Format full candidate FQDNs
    fqdns = [f"{sub}.{domain}" for sub in candidates if not domain.startswith(f"{sub}.")]
    if scope_profile is not None:
        fqdns = [fqdn for fqdn in fqdns if host_is_in_scope(fqdn, scope_profile)]

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        future_to_fqdn = {
            executor.submit(resolve_subdomain, fqdn, timeout): fqdn
            for fqdn in fqdns
        }
        for future in concurrent.futures.as_completed(future_to_fqdn):
            res = future.result()
            if res:
                discovered.append(res)

    discovered.sort(key=lambda x: x["subdomain"])

    # Analyze for exposed staging/dev environments
    exposed_dev_subdomains = []
    for item in discovered:
        sub_prefix = item["subdomain"].split(".")[0].lower()
        if sub_prefix in DEV_STAGING_KEYWORDS:
            exposed_dev_subdomains.append(f"{item['subdomain']} ({', '.join(item['ips'])})")

    if exposed_dev_subdomains:
        findings.append(
            create_finding(
                title=f"Publicly Exposed Development / Staging Subdomain(s) Detected",
                severity=Severity.MEDIUM.value,
                category=Category.CONTENT_DISCOVERY.value,
                description=(
                    f"Identified {len(exposed_dev_subdomains)} pre-production, development, or testing subdomain(s) "
                    "resolving to public IP addresses. Development environments often contain debug logs, unpatched code, or disabled authentication."
                ),
                evidence=f"Exposed Subdomains: {', '.join(exposed_dev_subdomains[:10])}",
                recommendation="Place staging and development environments behind internal VPNs or IP whitelists with strict authentication.",
                owasp="A02:2025-Security Misconfiguration",
                cwe="CWE-200",
                cvss=5.3,
                confidence=Confidence.HIGH.value,
                impact="Attackers can exploit vulnerable staging builds to steal credentials or discover unreleased source code.",
                remediation_effort="MEDIUM",
            )
        )

    if discovered:
        findings.append(
            create_finding(
                title=f"Attack Surface Discovery: {len(discovered)} Active Subdomains Identified",
                severity=Severity.INFO.value,
                category=Category.RECONNAISSANCE.value,
                description=f"Discovered {len(discovered)} active DNS subdomains for domain '{domain}'.",
                evidence=f"Subdomains: {', '.join(d['subdomain'] for d in discovered[:10])}...",
                recommendation="Maintain an accurate inventory of public DNS assets and decommission obsolete hostnames.",
                owasp="A02:2025-Security Misconfiguration",
                cwe="CWE-200",
                cvss=0.0,
            )
        )

    return discovered, findings


def run_subdomain_enumeration(
    target: str,
    timeout: Optional[int] = None,
    scope_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Execute complete Subdomain Enumeration audit against target."""
    start_time = time.time()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    data: Dict[str, Any] = {}

    try:
        scheme, hostname, port, path = parse_target_string(target)
    except Exception as e:
        return create_module_result(
            module_name="Subdomain Enumeration",
            target=target,
            success=False,
            errors=[f"Target parsing failed: {e}"],
            execution_time_seconds=time.time() - start_time,
        )

    if is_valid_ipv4(hostname) or hostname.lower() == "localhost":
        return create_module_result(
            module_name="Subdomain Enumeration",
            target=target,
            success=True,
            data={"notice": "Subdomain enumeration skipped for direct IP / localhost targets"},
            findings=[],
            execution_time_seconds=time.time() - start_time,
        )

    if not scope_profile:
        return create_module_result(
            module_name="Subdomain Enumeration",
            target=target,
            success=True,
            status="NOT_APPLICABLE",
            data={"notice": "Subdomain enumeration requires an explicit engagement scope."},
            findings=[],
            execution_time_seconds=time.time() - start_time,
        )

    # Extract base domain if multi-level (e.g. www.example.com -> example.com)
    domain_parts = hostname.split(".")
    base_domain = hostname if len(domain_parts) <= 2 else ".".join(domain_parts[-2:])

    try:
        discovered, sub_findings = enumerate_subdomains(
            base_domain,
            timeout=float(timeout or 1.5),
            scope_profile=scope_profile,
        )
        data["base_domain"] = base_domain
        data["discovered_count"] = len(discovered)
        data["discovered_subdomains"] = discovered
        findings.extend(sub_findings)
    except Exception as e:
        logger.error(f"Subdomain enumeration error for {base_domain}: {e}")
        errors.append(f"Subdomain enumeration exception: {e}")

    duration = time.time() - start_time
    return create_module_result(
        module_name="Subdomain Enumeration",
        target=target,
        success=len(data) > 0,
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
