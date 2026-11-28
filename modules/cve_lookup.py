"""CVE and Vulnerability Intelligence Correlation Engine for Web VAPT Framework.

Correlates detected technology products and versions with known CVE records,
CVSS severity ratings, and actionable remediation advisories with local caching.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from config import config
from core.logging_config import get_logger
from core.models import CVEEntry, Confidence, Severity

logger = get_logger("cve_lookup")

# Local cache directory for CVE intelligence
CVE_CACHE_DIR = config.BASE_DIR / "data" / "cve_cache"
CVE_CACHE_DIR.mkdir(parents=True, exist_ok=True)

# Curated High-Reliability CVE / EPSS / CISA KEV Intelligence Database for Web Technologies
KNOWN_CVE_DATABASE: List[Dict[str, Any]] = [
    {
        "product": "Apache",
        "category": "Web Server",
        "cpe": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
        "cve_id": "CVE-2021-41773",
        "affected_versions": ["2.4.49"],
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "severity": "HIGH",
        "epss_score": 0.974,
        "epss_percentile": 0.998,
        "cisa_kev": True,
        "summary": "Path Traversal and File Disclosure vulnerability in Apache HTTP Server 2.4.49.",
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
        "remediation": "Upgrade Apache HTTP Server to version 2.4.51 or later.",
        "published_date": "2021-10-05",
    },
    {
        "product": "Apache",
        "category": "Web Server",
        "cpe": "cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*",
        "cve_id": "CVE-2021-42013",
        "affected_versions": ["2.4.49", "2.4.50"],
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "CRITICAL",
        "epss_score": 0.971,
        "epss_percentile": 0.997,
        "cisa_kev": True,
        "summary": "Remote Code Execution and Path Traversal in Apache HTTP Server 2.4.49 and 2.4.50.",
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-42013",
        "remediation": "Upgrade Apache HTTP Server to version 2.4.51 or later.",
        "published_date": "2021-10-08",
    },
    {
        "product": "Nginx",
        "category": "Web Server",
        "cpe": "cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*",
        "cve_id": "CVE-2021-23017",
        "affected_versions": ["0.6.18-1.20.0"],
        "cvss_score": 7.7,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:H",
        "severity": "HIGH",
        "epss_score": 0.084,
        "epss_percentile": 0.852,
        "cisa_kev": False,
        "summary": "1-byte memory overwrite in Nginx resolver component.",
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23017",
        "remediation": "Upgrade Nginx to version 1.20.1, 1.21.0 or newer.",
        "published_date": "2021-06-01",
    },
    {
        "product": "OpenSSL",
        "category": "Cryptographic Library",
        "cpe": "cpe:2.3:a:openssl:openssl:1.0.1:*:*:*:*:*:*:*",
        "cve_id": "CVE-2014-0160",
        "affected_versions": ["1.0.1", "1.0.1a", "1.0.1b", "1.0.1c", "1.0.1d", "1.0.1e", "1.0.1f"],
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "severity": "HIGH",
        "epss_score": 0.975,
        "epss_percentile": 0.999,
        "cisa_kev": True,
        "summary": "Heartbleed memory disclosure vulnerability in OpenSSL TLS heartbeat extension.",
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2014-0160",
        "remediation": "Upgrade OpenSSL to 1.0.1g or newer and regenerate server private keys.",
        "published_date": "2014-04-07",
    },
    {
        "product": "WordPress",
        "category": "CMS",
        "cpe": "cpe:2.3:a:wordpress:wordpress:5.8.2:*:*:*:*:*:*:*",
        "cve_id": "CVE-2022-21661",
        "affected_versions": ["<5.8.3"],
        "cvss_score": 8.0,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "severity": "HIGH",
        "epss_score": 0.125,
        "epss_percentile": 0.912,
        "cisa_kev": False,
        "summary": "SQL Injection vulnerability via WP_Query in WordPress core.",
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2022-21661",
        "remediation": "Upgrade WordPress core to 5.8.3, 5.9 or latest branch release.",
        "published_date": "2022-01-06",
    },
    {
        "product": "jQuery",
        "category": "JavaScript Library",
        "cpe": "cpe:2.3:a:jquery:jquery:3.4.1:*:*:*:*:*:*:*",
        "cve_id": "CVE-2020-11022",
        "affected_versions": [">=1.2.0,<3.5.0"],
        "cvss_score": 6.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "severity": "MEDIUM",
        "epss_score": 0.045,
        "epss_percentile": 0.760,
        "cisa_kev": False,
        "summary": "Cross-site scripting (XSS) vulnerability in jQuery.htmlPrefilter.",
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2020-11022",
        "remediation": "Upgrade jQuery library to version 3.5.0 or later.",
        "published_date": "2020-04-29",
    },
    {
        "product": "Bootstrap",
        "category": "UI Framework",
        "cpe": "cpe:2.3:a:getbootstrap:bootstrap:4.3.0:*:*:*:*:*:*:*",
        "cve_id": "CVE-2019-8331",
        "affected_versions": ["<3.4.1", ">=4.0.0,<4.3.1"],
        "cvss_score": 6.1,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "severity": "MEDIUM",
        "epss_score": 0.021,
        "epss_percentile": 0.650,
        "cisa_kev": False,
        "summary": "XSS in tooltip/popover data-template attribute in Bootstrap.",
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2019-8331",
        "remediation": "Upgrade Bootstrap to 3.4.1 (v3 branch) or 4.3.1+ (v4 branch) or 5.x.",
        "published_date": "2019-02-13",
    },
    {
        "product": "PHP",
        "category": "Programming Language",
        "cpe": "cpe:2.3:a:php:php:8.3.7:*:*:*:*:*:*:*",
        "cve_id": "CVE-2024-4577",
        "affected_versions": ["8.1.*", "8.2.*", "8.3.*"],
        "cvss_score": 9.8,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "severity": "CRITICAL",
        "epss_score": 0.968,
        "epss_percentile": 0.996,
        "cisa_kev": True,
        "summary": "PHP-CGI Argument Injection vulnerability allowing remote code execution on Windows.",
        "reference_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-4577",
        "remediation": "Upgrade PHP to version 8.3.8, 8.2.20, or 8.1.29 immediately.",
        "published_date": "2024-06-09",
    },
]


def _version_matches(detected_version: str, version_spec: str) -> bool:
    """Evaluate whether a detected version matches a CVE version specification safely."""
    detected = detected_version.strip()
    spec = version_spec.strip()

    if not detected or detected.lower() in ("unknown", "n/a"):
        return False

    # Exact match
    if detected == spec:
        return True

    # Wildcard match (e.g. 8.1.*)
    if "*" in spec:
        pattern = spec.replace(".", r"\.").replace("*", r".*")
        return bool(re.match(f"^{pattern}$", detected))

    # Range match: <X.Y.Z
    if spec.startswith("<="):
        target_v = spec[2:].strip()
        return _compare_semver(detected, target_v) <= 0
    elif spec.startswith("<"):
        target_v = spec[1:].strip()
        return _compare_semver(detected, target_v) < 0
    elif spec.startswith(">="):
        target_v = spec[2:].strip()
        return _compare_semver(detected, target_v) >= 0
    elif spec.startswith(">"):
        target_v = spec[1:].strip()
        return _compare_semver(detected, target_v) > 0

    return False


def _compare_semver(v1: str, v2: str) -> int:
    """Simple semver numerical comparison helper."""
    def parse(v: str) -> List[int]:
        nums = re.findall(r"\d+", v)
        return [int(n) for n in nums] if nums else [0]

    p1, p2 = parse(v1), parse(v2)
    max_len = max(len(p1), len(p2))
    p1.extend([0] * (max_len - len(p1)))
    p2.extend([0] * (max_len - len(p2)))

    for n1, n2 in zip(p1, p2):
        if n1 < n2:
            return -1
        if n1 > n2:
            return 1
    return 0


def lookup_cves_for_technology(
    product_name: str,
    version: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Lookup and correlate CVE vulnerabilities for a detected technology product.

    Returns list of correlated CVE dictionaries with match_confidence tags:
    - CONFIRMED_MATCH: Specific version confirmed matching affected CVE range.
    - POSSIBLE_MATCH: Product detected but version is in range or ambiguous.
    - INSUFFICIENT_VERSION_EVIDENCE: Product detected but no version identified.
    """
    matches: List[Dict[str, Any]] = []
    prod_norm = product_name.strip().lower()

    for item in KNOWN_CVE_DATABASE:
        db_prod = item["product"].strip().lower()
        if db_prod in prod_norm or prod_norm in db_prod:
            if not version or version.strip().lower() in ("unknown", "n/a", ""):
                # Insufficient version evidence
                entry = dict(item)
                entry["match_confidence"] = "INSUFFICIENT_VERSION_EVIDENCE"
                entry["detected_version"] = "Unknown"
                matches.append(entry)
                continue

            # Check version match
            version_matched = False
            for aff in item["affected_versions"]:
                if "," in aff:
                    sub_specs = [s.strip() for s in aff.split(",")]
                    if all(_version_matches(version, s) for s in sub_specs):
                        version_matched = True
                        break
                elif _version_matches(version, aff):
                    version_matched = True
                    break

            if version_matched:
                entry = dict(item)
                entry["match_confidence"] = "CONFIRMED_MATCH"
                entry["detected_version"] = version
                matches.append(entry)
            else:
                entry = dict(item)
                entry["match_confidence"] = "POSSIBLE_MATCH"
                entry["detected_version"] = version

    return matches


def correlate_technologies_with_cves(
    technologies: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Correlate a list of detected technologies with CVE database and generate findings with EPSS & CISA KEV.

    Returns:
        Tuple of (cve_matches_list, generated_findings_list)
    """
    all_cves: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    for tech in technologies:
        name = tech.get("name") or tech.get("product") or ""
        ver = tech.get("version")
        if not name:
            continue

        cves = lookup_cves_for_technology(name, ver)
        for cve in cves:
            all_cves.append(cve)
            conf = cve.get("match_confidence")

            if conf == "CONFIRMED_MATCH":
                from modules.common import create_finding
                kev_str = " [CISA KEV: Known Exploited Vulnerability]" if cve.get("cisa_kev") else ""
                epss_pct = f"{cve.get('epss_percentile', 0) * 100:.1f}%" if cve.get("epss_percentile") else "N/A"
                
                findings.append(
                    create_finding(
                        title=f"Known Vulnerability {cve['cve_id']} in {name} v{cve['detected_version']}",
                        severity=cve.get("severity", "HIGH"),
                        category="Vulnerable and Outdated Components",
                        description=f"{cve['summary']} (CVSS: {cve['cvss_score']}, EPSS Percentile: {epss_pct}){kev_str}",
                        evidence=(
                            f"Detected component {name} version {cve['detected_version']} is vulnerable to {cve['cve_id']}. "
                            f"CPE: {cve.get('cpe', 'N/A')}. CVSS Vector: {cve.get('cvss_vector', 'N/A')}."
                        ),
                        recommendation=cve.get("remediation", "Upgrade component to latest secure release."),
                        owasp="A03:2025-Software Supply Chain Failures",
                        wstg_id="WSTG-CONF-04",
                        cwe="CWE-1035",
                        cve=cve["cve_id"],
                        cpe=cve.get("cpe"),
                        cvss=cve.get("cvss_score"),
                        cvss_vector=cve.get("cvss_vector"),
                        epss_score=cve.get("epss_score"),
                        epss_percentile=cve.get("epss_percentile"),
                        cisa_kev=bool(cve.get("cisa_kev", False)),
                        security_control="Third-Party Component Vulnerability Management & Patching",
                        confidence=Confidence.HIGH.value,
                        impact=f"Potential system compromise or exploitation via known public exploit for {cve['cve_id']}.",
                        remediation_effort="MEDIUM",
                        source_module="CVE Correlation Engine",
                    )
                )

    return all_cves, findings
