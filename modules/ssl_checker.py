"""SSL/TLS Configuration and Certificate Audit Module for Web VAPT Framework.

Inspects certificate validity, cipher suites, protocol versions, expiration dates,
hostname mismatch, and cryptographic weakness.
"""

from __future__ import annotations

import datetime
import socket
import ssl
import time
from typing import Any, Dict, List, Optional, Tuple

from config import config
from modules.common import (
    Category,
    Confidence,
    ModuleResult,
    Severity,
    create_finding,
    create_module_result,
    get_logger,
)
from modules.target_validator import parse_target_string

logger = get_logger("ssl_checker")


def inspect_certificate(hostname: str, port: int = 443, timeout: float = 5.0) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Retrieve and analyze the SSL/TLS certificate for a target host."""
    cert_info: Dict[str, Any] = {}
    findings: List[Dict[str, Any]] = []

    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # Permissive to inspect broken/self-signed certs

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert(binary_form=False)
                cipher = ssock.cipher()
                version = ssock.version()

                cert_info["negotiated_protocol"] = version
                cert_info["negotiated_cipher"] = cipher[0] if cipher else "Unknown"

                # If binary form needed for deeper X.509 parsing
                der_cert = ssock.getpeercert(binary_form=True)
    except (socket.timeout, socket.error, ssl.SSLError, ConnectionRefusedError, OSError) as e:
        logger.debug(f"SSL connection failed to {hostname}:{port}: {e}")
        return {}, []

    # Parse certificate fields
    if der_cert:
        try:
            from cryptography import x509
            from cryptography.hazmat.backends import default_backend

            x509_cert = x509.load_der_x509_certificate(der_cert, default_backend())

            # Subject and Issuer
            subject_parts = [f"{attr.oid._name}={attr.value}" for attr in x509_cert.subject]
            issuer_parts = [f"{attr.oid._name}={attr.value}" for attr in x509_cert.issuer]
            subject_str = ", ".join(subject_parts)
            issuer_str = ", ".join(issuer_parts)

            # Dates
            not_before = x509_cert.not_valid_before_utc
            not_after = x509_cert.not_valid_after_utc
            now = datetime.datetime.now(datetime.timezone.utc)
            days_left = (not_after - now).days

            # SANs
            sans = []
            try:
                san_ext = x509_cert.extensions.get_extension_for_oid(x509.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
                sans = san_ext.value.get_values_for_type(x509.DNSName)
            except Exception:
                pass

            cert_info.update({
                "subject": subject_str,
                "issuer": issuer_str,
                "valid_from": not_before.isoformat(),
                "valid_to": not_after.isoformat(),
                "days_remaining": days_left,
                "sans": sans,
                "serial_number": str(x509_cert.serial_number),
                "signature_algorithm": x509_cert.signature_algorithm_oid._name,
            })

            # Check expiration
            if days_left < 0:
                findings.append(
                    create_finding(
                        title="Expired TLS/SSL Certificate",
                        severity=Severity.CRITICAL.value,
                        category=Category.SSL_TLS.value,
                        classification="MISCONFIGURATION",
                        status="CONFIRMED",
                        description=f"The SSL/TLS certificate expired {abs(days_left)} days ago on {not_after.date()}.",
                        evidence=f"Valid To: {not_after.isoformat()} (Expired {abs(days_left)} days ago)",
                        recommendation="Renew and correctly deploy a valid TLS certificate.",
                        owasp="A04:2025-Cryptographic Failures",
                        cwe="CWE-298",
                        cvss=8.2,
                        confidence=Confidence.HIGH.value,
                        impact="An expired certificate can cause client trust and secure connectivity failures.",
                        remediation_effort="LOW",
                    )
                )
            elif days_left <= 30:
                findings.append(
                    create_finding(
                        title="SSL/TLS Certificate Expiring Soon",
                        severity=Severity.MEDIUM.value,
                        category=Category.SSL_TLS.value,
                        description=f"The certificate will expire in {days_left} days ({not_after.date()}).",
                        evidence=f"Valid To: {not_after.isoformat()} ({days_left} days remaining)",
                        recommendation="Schedule automated certificate renewal to prevent service outages.",
                        owasp="A04:2025-Cryptographic Failures",
                        cwe="CWE-298",
                        cvss=5.3,
                        confidence=Confidence.HIGH.value,
                        impact="Impending service downtime or browser certificate warnings.",
                        remediation_effort="LOW",
                    )
                )

            # Self-signed certificate check
            is_self_signed = (x509_cert.issuer == x509_cert.subject)
            cert_info["is_self_signed"] = is_self_signed
            if is_self_signed:
                findings.append(
                    create_finding(
                        title="Self-Signed SSL/TLS Certificate Detected",
                        severity=Severity.HIGH.value,
                        category=Category.SSL_TLS.value,
                        description="The SSL certificate is self-signed and was not issued by a trusted public Certificate Authority.",
                        evidence=f"Issuer matches Subject: {issuer_str}",
                        recommendation="Deploy a valid certificate issued by a trusted public CA (e.g. Let's Encrypt, DigiCert).",
                        owasp="A04:2025-Cryptographic Failures",
                        cwe="CWE-295",
                        cvss=7.4,
                        confidence=Confidence.HIGH.value,
                        impact="Enables Man-in-the-Middle (MitM) attacks because clients cannot verify identity.",
                        remediation_effort="LOW",
                    )
                )

            # Hostname mismatch check
            target_clean = hostname.lower()
            matching_names = [s.lower() for s in sans]
            # Common Name
            for attr in x509_cert.subject:
                if attr.oid._name == "commonName":
                    matching_names.append(str(attr.value).lower())

            matched = False
            for name in matching_names:
                if name == target_clean:
                    matched = True
                    break
                if name.startswith("*."):
                    suffix = name[2:]
                    if target_clean.endswith(suffix) and target_clean.count(".") == suffix.count(".") + 1:
                        matched = True
                        break

            if not matched and matching_names and target_clean != "localhost" and not target_clean.startswith("127."):
                findings.append(
                    create_finding(
                        title="SSL/TLS Certificate Hostname Mismatch",
                        severity=Severity.HIGH.value,
                        category=Category.SSL_TLS.value,
                        description=f"The certificate Subject/SANs ({', '.join(matching_names[:5])}) do not match target hostname '{target_clean}'.",
                        evidence=f"Target: {target_clean} vs Certificate SANs: {', '.join(matching_names[:5])}",
                        recommendation="Reissue the certificate to include the exact domain or wildcard matching this hostname.",
                        owasp="A04:2025-Cryptographic Failures",
                        cwe="CWE-297",
                        cvss=7.4,
                        confidence=Confidence.HIGH.value,
                        impact="Clients will encounter SSL certificate validation errors and connection termination.",
                        remediation_effort="LOW",
                    )
                )

            # Check weak signature algorithm (MD5, SHA1)
            sig_algo = str(x509_cert.signature_algorithm_oid._name).lower()
            if "sha1" in sig_algo or "md5" in sig_algo:
                findings.append(
                    create_finding(
                        title="Weak SSL/TLS Certificate Signature Algorithm",
                        severity=Severity.HIGH.value,
                        category=Category.SSL_TLS.value,
                        description=f"The certificate is signed using obsolete hashing algorithm '{sig_algo}'.",
                        evidence=f"Signature Algorithm: {sig_algo}",
                        recommendation="Reissue the certificate using SHA-256 or SHA-384 with RSA 2048+ or ECC.",
                        owasp="A04:2025-Cryptographic Failures",
                        cwe="CWE-328",
                        cvss=7.1,
                        confidence=Confidence.HIGH.value,
                        impact="Susceptible to hash collision and forgery attacks.",
                        remediation_effort="LOW",
                    )
                )

        except Exception as e:
            logger.debug(f"Cryptography X509 parse error: {e}")

    # Check negotiated protocol version
    negotiated = cert_info.get("negotiated_protocol", "")
    if negotiated in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
        findings.append(
            create_finding(
                title=f"Deprecated SSL/TLS Protocol Version ({negotiated})",
                severity=Severity.HIGH.value,
                category=Category.SSL_TLS.value,
                description=f"The server negotiated {negotiated}, which is deprecated, insecure, and vulnerable to protocol downgrade attacks.",
                evidence=f"Negotiated Protocol: {negotiated}",
                recommendation="Disable TLS 1.0, TLS 1.1, and SSLv3 on the web server. Enforce TLS 1.2 and TLS 1.3 only.",
                owasp="A04:2025-Cryptographic Failures",
                cwe="CWE-326",
                cvss=7.5,
                confidence=Confidence.HIGH.value,
                impact="Allows cryptographic downgrade and exposure of encrypted data in transit (e.g. POODLE, BEAST).",
                remediation_effort="MEDIUM",
            )
        )

    return cert_info, findings


from core.validators import is_private_or_loopback_ip


def run_ssl_audit(
    target: str,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute SSL/TLS certificate and protocol configuration assessment."""
    start_time = time.time()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    data: Dict[str, Any] = {}

    try:
        scheme, hostname, port, path = parse_target_string(target)
    except Exception as e:
        return create_module_result(
            module_name="SSL/TLS Configuration",
            target=target,
            success=False,
            errors=[f"Target parsing failed: {e}"],
            execution_time_seconds=time.time() - start_time,
        )

    # Determine if target is a local, loopback, or private lab environment
    is_local = (
        hostname.lower() in ("localhost", "127.0.0.1", "::1")
        or is_private_or_loopback_ip(hostname)
    )

    # 1. Plain HTTP on localhost / private lab environment -> NOT_APPLICABLE
    if scheme == "http" and is_local:
        data = {
            "status": "NOT_APPLICABLE",
            "ssl_evaluated": False,
            "reason": (
                f"Target is configured for plain HTTP in local/lab environment ({hostname}:{port}). "
                "TLS/SSL certificate audit is not applicable."
            ),
            "scheme": scheme,
            "port": port,
        }
        return create_module_result(
            module_name="SSL/TLS Configuration",
            target=target,
            success=True,
            status="NOT_APPLICABLE",
            data=data,
            findings=[],
            errors=[],
            execution_time_seconds=time.time() - start_time,
        )

    # 2. Standard external HTTP target (port 80)
    ssl_port = port if port else (443 if scheme == "https" else 80)

    if scheme == "http" and ssl_port == 80:
        # First verify if target port 80 is actually reachable
        http_reachable = False
        try:
            with socket.create_connection((hostname, 80), timeout=float(timeout or 4)):
                http_reachable = True
        except ConnectionRefusedError:
            errors.append(f"Connection refused: No HTTP service is listening on {hostname}:80.")
            http_reachable = False
        except socket.timeout:
            errors.append(f"Connection timed out connecting to {hostname}:80.")
            http_reachable = False
        except Exception as e:
            errors.append(f"Could not connect to {hostname}:80 ({e}).")
            http_reachable = False

        if not http_reachable:
            return create_module_result(
                module_name="SSL/TLS Configuration",
                target=target,
                success=False,
                status="INCONCLUSIVE",
                data={},
                findings=[],
                errors=errors,
                execution_time_seconds=time.time() - start_time,
            )

        # Check if HTTP target has an HTTPS port open
        cert_info, ssl_findings = inspect_certificate(hostname, port=443, timeout=float(timeout or 4))
        if cert_info:
            data = cert_info
            findings.extend(ssl_findings)
            findings.append(
                create_finding(
                    title="Unencrypted HTTP Scheme in Use",
                    severity=Severity.MEDIUM.value,
                    category=Category.SSL_TLS.value,
                    description="The target was accessed over unencrypted plain-text HTTP (port 80), though port 443 is available.",
                    evidence=f"Target URL scheme is HTTP: {target}",
                    recommendation="Enforce automatic HTTP-to-HTTPS 301 redirection and deploy Strict-Transport-Security (HSTS).",
                    owasp="A04:2025-Cryptographic Failures",
                    cwe="CWE-319",
                    cvss=5.9,
                    confidence=Confidence.HIGH.value,
                    impact="Cleartext network transmission allows local eavesdropping and credentials interception.",
                    remediation_effort="LOW",
                )
            )
        else:
            findings.append(
                create_finding(
                    title="Plaintext HTTP Only (No HTTPS Detected)",
                    severity=Severity.HIGH.value,
                    category=Category.SSL_TLS.value,
                    description="The target only operates over unencrypted HTTP with no HTTPS service detected.",
                    evidence="Port 443 TLS handshake failed or closed while port 80 is open.",
                    recommendation="Acquire an SSL/TLS certificate and configure HTTPS on port 443.",
                    owasp="A04:2025-Cryptographic Failures",
                    cwe="CWE-319",
                    cvss=7.5,
                    confidence=Confidence.HIGH.value,
                    impact="All network communications including passwords and session tokens are transmitted in plaintext.",
                    remediation_effort="MEDIUM",
                )
            )
    elif scheme == "http":
        # Plain HTTP on non-standard port (e.g. external :8080)
        data = {
            "status": "NOT_APPLICABLE",
            "reason": f"Target specified plain HTTP scheme on custom port {ssl_port}. TLS audit is not applicable.",
        }
    else:
        # Standard HTTPS target
        cert_info, ssl_findings = inspect_certificate(hostname, port=ssl_port, timeout=float(timeout or 5))
        data = cert_info
        findings.extend(ssl_findings)
        if not cert_info:
            # Check why TLS connection failed
            try:
                with socket.create_connection((hostname, ssl_port), timeout=float(timeout or 4)):
                    errors.append(f"TLS/SSL handshake failure on {hostname}:{ssl_port}: Server accepted TCP but failed TLS handshake.")
            except ConnectionRefusedError:
                errors.append(f"Connection refused: No service is listening on {hostname}:{ssl_port}.")
            except socket.timeout:
                errors.append(f"Connection timed out connecting to {hostname}:{ssl_port}.")
            except Exception as e:
                errors.append(f"Could not establish TLS connection to {hostname}:{ssl_port}: {e}")

    duration = time.time() - start_time
    is_success = len(data) > 0 or len(findings) > 0 or len(errors) == 0
    mod_status = "SUCCESS" if is_success and not errors else ("WARNING" if is_success else "INCONCLUSIVE")
    return create_module_result(
        module_name="SSL/TLS Configuration",
        target=target,
        success=is_success,
        status=mod_status,
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
