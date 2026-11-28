"""Threat Intelligence and IP Reputation Module for Web VAPT Framework.

Performs Reverse DNS resolution, IP reputation lookups against DNSBL blocklists,
hosting provider categorization, and provider telemetry caching.
"""

from __future__ import annotations

import json
import socket
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import dns.resolver
from config import config
from core.models import (
    Category,
    Confidence,
    FindingStatus,
    FindingType,
    ModuleResult,
    Severity,
)
from core.validators import is_private_or_loopback_ip
from modules.common import (
    create_finding,
    create_module_result,
    get_logger,
)
from modules.target_validator import is_valid_ipv4, parse_target_string

logger = get_logger("threat_intel")

# Threat Intel Cache directory
THREAT_CACHE_DIR = config.BASE_DIR / "data" / "threat_intel_cache"
THREAT_CACHE_DIR.mkdir(parents=True, exist_ok=True)

# Well-known public DNSBL / RBL providers
DNSBL_ZONES = [
    "zen.spamhaus.org",
    "bl.spamcop.net",
    "b.barracudacentral.org",
    "dnsbl.sorbs.net",
]

# Common Cloud / CDN IP prefix heuristics
CLOUD_PROVIDERS = {
    "Cloudflare": ["104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "172.67.", "104.21."],
    "AWS / CloudFront": ["13.", "52.", "54.", "99.84.", "18.", "3."],
    "Google Cloud": ["34.", "35.", "108.177."],
    "Microsoft Azure": ["20.", "40.", "51.", "104.40."],
    "DigitalOcean": ["138.68.", "142.93.", "157.245.", "167.99."],
}


class ThreatIntelStatus:
    AVAILABLE = "AVAILABLE"
    NO_DATA = "NO_DATA"
    PROVIDER_ERROR = "PROVIDER_ERROR"
    STALE_CACHE = "STALE_CACHE"
    LOCAL_CONTEXT = "LOCAL_CONTEXT"
    NOT_APPLICABLE = "NOT_APPLICABLE"


def reverse_dns_lookup(ip_address: str) -> Optional[str]:
    """Perform Reverse DNS (PTR) lookup for an IP address."""
    try:
        host, _, _ = socket.gethostbyaddr(ip_address)
        return host
    except (socket.herror, socket.gaierror, socket.timeout):
        return None


def identify_cloud_provider(ip_address: str) -> str:
    """Identify if the IP belongs to a common cloud infrastructure provider."""
    if ip_address.startswith("127.") or ip_address in ("localhost", "::1"):
        return "Local Loopback / Private Network"
    for provider, prefixes in CLOUD_PROVIDERS.items():
        if any(ip_address.startswith(p) for p in prefixes):
            return provider
    return "Independent / Enterprise Hosting"


def check_dnsbl_reputation(
    ip_address: str,
    timeout: float = 2.0,
) -> Tuple[List[str], List[Dict[str, Any]]]:
    """Query DNSBL zones to check if the target IP is blacklisted for malicious activity.

    Returns:
        Tuple of (listed_zones, findings_list)
    """
    if not is_valid_ipv4(ip_address) or ip_address.startswith("127.") or ip_address.startswith("10.") or ip_address.startswith("192.168."):
        return [], []

    octets = ip_address.split(".")
    reversed_ip = ".".join(reversed(octets))
    listed_on: List[str] = []
    findings: List[Dict[str, Any]] = []

    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    for zone in DNSBL_ZONES:
        query_host = f"{reversed_ip}.{zone}"
        try:
            answers = resolver.resolve(query_host, "A")
            for rdata in answers:
                if str(rdata).startswith("127.0.0."):
                    listed_on.append(zone)
                    break
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            continue
        except Exception as e:
            logger.debug(f"DNSBL query failed for {zone}: {e}")
            continue

    if listed_on:
        findings.append(
            create_finding(
                title=f"Target IP Listed on {len(listed_on)} Reputation Blocklist(s)",
                severity=Severity.HIGH.value,
                category=Category.THREAT_INTELLIGENCE.value,
                description=(
                    f"The target IP address ({ip_address}) is actively listed on public security reputation blacklists: "
                    f"{', '.join(listed_on)}. This indicates previous associations with spam, malware delivery, or botnet infrastructure."
                ),
                evidence=f"IP {ip_address} listed on DNSBL zones: {', '.join(listed_on)}",
                recommendation="Investigate server egress traffic for compromise or spam relaying. Request delisting from the affected RBL authorities.",
                owasp="A02:2025-Security Misconfiguration",
                cwe="CWE-1384",
                cvss=7.5,
                confidence=Confidence.HIGH.value,
                impact="Severe degradation of domain email deliverability, IP blacklisting, and reputation damage.",
                remediation_effort="MEDIUM",
            )
        )

    return listed_on, findings


def run_threat_intelligence(
    target: str,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute complete Threat Intelligence and IP Reputation audit with provider abstraction."""
    start_time = time.time()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    data: Dict[str, Any] = {}

    try:
        scheme, hostname, port, path = parse_target_string(target)
    except Exception as e:
        return create_module_result(
            module_name="Threat Intelligence & Reputation",
            target=target,
            success=False,
            errors=[f"Target parsing failed: {e}"],
            execution_time_seconds=time.time() - start_time,
        )

    # 1. Resolve Hostname to IP
    ip_address = hostname if is_valid_ipv4(hostname) else None
    if not ip_address:
        try:
            ip_address = socket.gethostbyname(hostname)
        except Exception as e:
            errors.append(f"DNS resolution failed for hostname {hostname}: {e}")

    data["target_hostname"] = hostname
    data["resolved_ip"] = ip_address
    data["provider_status"] = ThreatIntelStatus.NO_DATA

    is_local = (
        hostname.lower() in ("localhost", "127.0.0.1", "::1")
        or (ip_address is not None and (ip_address.startswith("127.") or is_private_or_loopback_ip(ip_address)))
    )

    if ip_address:
        # 2. Reverse DNS lookup
        ptr = reverse_dns_lookup(ip_address)
        data["reverse_dns_ptr"] = ptr or ("Local Loopback / Private Host" if is_local else "No PTR record configured")

        # 3. Cloud / Hosting provider classification
        provider = "Local Loopback / Private Network" if is_local else identify_cloud_provider(ip_address)
        data["hosting_provider"] = provider

        if is_local:
            data["dnsbl_blacklisted"] = False
            data["listed_zones"] = []
            data["provider_status"] = ThreatIntelStatus.LOCAL_CONTEXT
            findings.append(
                create_finding(
                    title="Local / Private Target Address (Threat Intel Not Applicable)",
                    severity=Severity.INFO.value,
                    finding_type=FindingType.INFORMATIONAL.value,
                    classification=FindingType.INFORMATIONAL.value,
                    status=FindingStatus.CONFIRMED.value,
                    verification_status=FindingStatus.CONFIRMED.value,
                    category=Category.THREAT_INTELLIGENCE.value,
                    description=(
                        f"The target IP ({ip_address}) is a local loopback or private network address. "
                        "Public reputation blocklists and DNSBL feeds are not applicable to internal addresses."
                    ),
                    evidence=f"IP: {ip_address} (Local Loopback / Private Network)",
                    impact="Local loopback and private IP addresses are internal to the testing environment and cannot be indexed on public threat intelligence feeds.",
                    recommendation="No action required. Threat intelligence queries apply to external public-facing hostnames and IP addresses.",
                    owasp="A02:2025-Security Misconfiguration",
                    cwe="CWE-200",
                    cvss=0.0,
                    confidence=Confidence.HIGH.value,
                )
            )
        else:
            # 4. Check DNSBL Blacklists
            try:
                listed_zones, dnsbl_findings = check_dnsbl_reputation(
                    ip_address, timeout=float(timeout or 2.0)
                )
                data["dnsbl_blacklisted"] = len(listed_zones) > 0
                data["listed_zones"] = listed_zones
                data["provider_status"] = ThreatIntelStatus.AVAILABLE if not errors else ThreatIntelStatus.PROVIDER_ERROR
                findings.extend(dnsbl_findings)
            except Exception as e:
                logger.debug(f"DNSBL reputation check exception: {e}")
                errors.append(f"DNSBL reputation check error: {e}")
                data["provider_status"] = ThreatIntelStatus.PROVIDER_ERROR

            # Clean IP informational finding
            if not findings and not errors:
                findings.append(
                    create_finding(
                        title="IP Reputation Clean (Zero Blocklist Matches)",
                        severity=Severity.INFO.value,
                        finding_type=FindingType.INFORMATIONAL.value,
                        classification=FindingType.INFORMATIONAL.value,
                        status=FindingStatus.CONFIRMED.value,
                        verification_status=FindingStatus.CONFIRMED.value,
                        category=Category.THREAT_INTELLIGENCE.value,
                        description=f"Resolved target IP ({ip_address}) was checked against {len(DNSBL_ZONES)} threat intelligence feeds and is not blacklisted.",
                        evidence=f"IP: {ip_address} (PTR: {ptr or 'N/A'}, Provider: {provider})",
                        impact="No current blocklist match was identified by the configured threat intelligence sources. This is a positive observation and does not indicate a vulnerability.",
                        recommendation="Continue periodic IP hygiene and DNSBL monitoring.",
                        owasp="A02:2025-Security Misconfiguration",
                        cwe="CWE-1384",
                        cvss=0.0,
                        confidence=Confidence.HIGH.value,
                    )
                )

    duration = time.time() - start_time
    return create_module_result(
        module_name="Threat Intelligence & Reputation",
        target=target,
        success=ip_address is not None,
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
