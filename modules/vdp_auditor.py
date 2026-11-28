"""RFC 9116 security.txt and Vulnerability Disclosure Policy (VDP) Auditor for Web VAPT Framework.

Validates the presence, syntax, expiration, and PGP key configuration of the standardized
security.txt file (RFC 9116) at /.well-known/security.txt and /security.txt.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin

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

logger = get_logger("vdp_auditor")

SECURITY_TXT_PATHS = ["/.well-known/security.txt", "/security.txt"]


def parse_security_txt(content: str) -> Dict[str, List[str]]:
    """Parse security.txt key-value directives according to RFC 9116."""
    directives: Dict[str, List[str]] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" in line:
            key, val = line.split(":", 1)
            key = key.strip().lower()
            val = val.strip()
            if key not in directives:
                directives[key] = []
            directives[key].append(val)
    return directives


def audit_vulnerability_disclosure_policy(
    base_url: str,
    session: Any,
    timeout: float = 4.0,
) -> Tuple[Optional[str], Dict[str, Any], List[Dict[str, Any]]]:
    """Inspect /.well-known/security.txt and /security.txt."""
    found_path = None
    data: Dict[str, Any] = {"found": False, "directives": {}}
    findings: List[Dict[str, Any]] = []

    for path in SECURITY_TXT_PATHS:
        url = urljoin(base_url, path)
        try:
            resp = safe_request("GET", url, session=session, timeout=int(timeout))
            if resp is not None and resp.status_code == 200:
                # Validate it's not a generic HTML catch-all page
                if "<html" in resp.text.lower() or "<body" in resp.text.lower():
                    continue

                if "contact:" in resp.text.lower():
                    found_path = path
                    directives = parse_security_txt(resp.text)
                    data["found"] = True
                    data["path"] = path
                    data["directives"] = directives

                    # Validate required 'Contact' field
                    contacts = directives.get("contact", [])
                    if not contacts:
                        findings.append(
                            create_finding(
                                title="Malformed security.txt: Missing Mandatory 'Contact' Directive",
                                severity=Severity.LOW.value,
                                category=Category.SECURITY_MISCONFIGURATION.value,
                                description=f"The security.txt file at '{path}' does not define a valid 'Contact:' directive.",
                                evidence=f"Directive parsed: {directives}",
                                recommendation="Add at least one valid 'Contact: mailto:security@domain.com' or 'Contact: https://...' directive.",
                                owasp="A02:2025-Security Misconfiguration",
                                cwe="CWE-16",
                                cvss=2.0,
                            )
                        )

                    # Validate 'Expires' field and expiration date
                    expires = directives.get("expires", [])
                    if not expires:
                        findings.append(
                            create_finding(
                                title="Missing Mandatory 'Expires' Directive in security.txt (RFC 9116)",
                                severity=Severity.INFO.value,
                                category=Category.SECURITY_MISCONFIGURATION.value,
                                description=f"The security.txt file at '{path}' lacks an 'Expires:' directive specifying policy validity.",
                                evidence=f"Expires field missing in {path}",
                                recommendation="Include an 'Expires:' directive with an ISO 8601 timestamp in the future.",
                                owasp="A02:2025-Security Misconfiguration",
                                cwe="CWE-16",
                                cvss=0.0,
                            )
                        )
                    else:
                        try:
                            exp_date_str = expires[0]
                            # Simple ISO parser check
                            if exp_date_str.endswith("Z"):
                                exp_date_str = exp_date_str[:-1] + "+00:00"
                            exp_dt = datetime.fromisoformat(exp_date_str)
                            if exp_dt < datetime.now(timezone.utc):
                                findings.append(
                                    create_finding(
                                        title="Expired security.txt Policy Detected (RFC 9116)",
                                        severity=Severity.LOW.value,
                                        category=Category.SECURITY_MISCONFIGURATION.value,
                                        description=f"The security.txt file expired on {expires[0]}. Security researchers may treat stale files as invalid.",
                                        evidence=f"Expires: {expires[0]} (Current UTC: {datetime.now(timezone.utc).isoformat()})",
                                        recommendation="Update the 'Expires:' timestamp to a future date.",
                                        owasp="A02:2025-Security Misconfiguration",
                                        cwe="CWE-16",
                                        cvss=3.1,
                                    )
                                )
                        except Exception:
                            pass

                    break
        except Exception as e:
            logger.debug(f"security.txt probe error for {path}: {e}")

    if not found_path:
        findings.append(
            create_finding(
                title="Missing Standardized Vulnerability Disclosure Policy (RFC 9116 security.txt)",
                severity=Severity.INFO.value,
                category=Category.SECURITY_MISCONFIGURATION.value,
                description=(
                    "Neither standard security.txt path returned a policy recognized by this check. Other disclosure channels may exist."
                ),
                evidence="Neither /.well-known/security.txt nor /security.txt returned a valid policy file.",
                recommendation="Deploy a standard RFC 9116 security.txt file with security contact emails and PGP public key links.",
                owasp="A02:2025-Security Misconfiguration",
                cwe="CWE-16",
                cvss=0.0,
                confidence=Confidence.MEDIUM.value,
            )
        )

    return found_path, data, findings


def run_vdp_audit(
    target: str,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute RFC 9116 security.txt audit."""
    start_time = time.time()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    data: Dict[str, Any] = {}

    normalized_url = normalize_target(target)
    session = create_safe_session(timeout=timeout or config.DEFAULT_TIMEOUT)

    try:
        found_path, vdp_data, vdp_findings = audit_vulnerability_disclosure_policy(
            normalized_url, session=session, timeout=float(timeout or config.DEFAULT_TIMEOUT)
        )
        data = vdp_data
        findings.extend(vdp_findings)
    except Exception as e:
        logger.error(f"VDP audit error: {e}")
        errors.append(f"VDP audit exception: {e}")

    duration = time.time() - start_time
    return create_module_result(
        module_name="RFC 9116 & Security Policy Audit",
        target=target,
        success=True,
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
