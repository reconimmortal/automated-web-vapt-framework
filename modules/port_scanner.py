"""Port and Service Discovery Module for Web VAPT Framework.

Performs concurrent TCP socket port scanning, service identification,
and dangerous port exposure detection.
"""

from __future__ import annotations

import concurrent.futures
import socket
import time
from typing import Any, Dict, List, Optional, Tuple

from config import config
from core.models import FindingStatus, FindingType
from core.validators import is_private_or_loopback_ip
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

logger = get_logger("port_scanner")

# Common port service mapping
PORT_SERVICES: Dict[int, str] = {
    21: "FTP (File Transfer Protocol)",
    22: "SSH (Secure Shell)",
    23: "Telnet (Unencrypted Remote Shell)",
    25: "SMTP (Mail Transfer)",
    53: "DNS (Domain Name System)",
    80: "HTTP (Web Server)",
    110: "POP3 (Mail Retrieval)",
    111: "RPCBind",
    135: "Microsoft RPC",
    139: "NetBIOS Session Service",
    143: "IMAP (Mail Retrieval)",
    443: "HTTPS (Encrypted Web Server)",
    445: "Microsoft SMB (File Sharing)",
    993: "IMAPS (Encrypted IMAP)",
    995: "POP3S (Encrypted POP3)",
    1433: "Microsoft SQL Server",
    1521: "Oracle Database",
    3306: "MySQL / MariaDB Database",
    3389: "RDP (Remote Desktop Protocol)",
    5432: "PostgreSQL Database",
    5900: "VNC Remote Desktop",
    6379: "Redis In-Memory Store",
    8000: "HTTP Alternative (Dev Server)",
    8080: "HTTP Proxy / Alternative Web",
    8443: "HTTPS Alternative Web",
    8888: "HTTP Alternative Web",
    9000: "FastCGI / SonarQube / Dev Port",
    9200: "Elasticsearch REST API",
    27017: "MongoDB Database",
}

DEFAULT_PORTS = list(PORT_SERVICES.keys())


def parse_port_range(port_spec: Optional[str]) -> List[int]:
    """Parse port range strings like '80,443', '1-1024', or use default list."""
    if not port_spec or port_spec in ("1-1024", "default"):
        return DEFAULT_PORTS

    ports: List[int] = []
    chunks = port_spec.split(",")
    for chunk in chunks:
        chunk = chunk.strip()
        if "-" in chunk:
            try:
                start, end = map(int, chunk.split("-", 1))
                if 1 <= start <= 65535 and 1 <= end <= 65535 and start <= end:
                    # Cap large scans to 300 ports for responsiveness
                    if end - start > 300:
                        end = start + 300
                    ports.extend(range(start, end + 1))
            except ValueError:
                pass
        else:
            try:
                p = int(chunk)
                if 1 <= p <= 65535:
                    ports.append(p)
            except ValueError:
                pass

    return sorted(list(set(ports))) if ports else DEFAULT_PORTS


def probe_single_port(ip_or_host: str, port: int, timeout: float = 0.6) -> Optional[Dict[str, Any]]:
    """Attempt TCP connection and grab service banner."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip_or_host, port))
            if result == 0:
                service_name = PORT_SERVICES.get(port, "Unknown Service")
                banner = ""
                # Attempt safe banner grab
                try:
                    if port in (80, 8080, 8000, 8888):
                        sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                    sock.settimeout(0.3)
                    raw_banner = sock.recv(256)
                    banner = raw_banner.decode("utf-8", errors="ignore").strip()
                except Exception:
                    pass

                return {
                    "port": port,
                    "state": "OPEN",
                    "service": service_name,
                    "banner": banner[:100] if banner else None,
                }
    except Exception:
        pass
    return None


def scan_ports(
    hostname: str,
    ports: Optional[List[int]] = None,
    max_threads: int = 50,
    timeout: float = 0.6,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Scan ports concurrently and generate security findings."""
    target_ports = ports or DEFAULT_PORTS
    open_ports: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_threads) as executor:
        future_to_port = {
            executor.submit(probe_single_port, hostname, p, timeout): p
            for p in target_ports
        }
        for future in concurrent.futures.as_completed(future_to_port):
            res = future.result()
            if res:
                open_ports.append(res)

    open_ports.sort(key=lambda x: x["port"])

    is_local = (
        hostname.lower() in ("localhost", "127.0.0.1", "::1")
        or is_private_or_loopback_ip(hostname)
    )

    # Analyze open ports for risky services
    for p_info in open_ports:
        port = p_info["port"]

        # Telnet
        if port == 23:
            findings.append(
                create_finding(
                    title="Exposed Insecure Telnet Service (Port 23)",
                    severity=Severity.HIGH.value,
                    category=Category.NETWORK_SECURITY.value,
                    description="Telnet transmits all login credentials and session data in cleartext without encryption.",
                    evidence=f"Port 23/TCP open. Banner: {p_info.get('banner') or 'Telnet'}",
                    recommendation="Disable the Telnet daemon immediately and replace with SSH (Port 22).",
                    owasp="A04:2025-Cryptographic Failures",
                    cwe="CWE-319",
                    cvss=7.5,
                )
            )

        # Database Listeners
        if port in (3306, 5432, 1433, 1521, 6379, 27017, 9200):
            db_desc = (
                f"Database port {port} ({p_info['service']}) is reachable from the scanner's local environment and increases the local attack surface."
                if is_local
                else f"Database port {port} ({p_info['service']}) is exposed directly to the public network, increasing risk of brute-force and remote exploitation."
            )
            db_rec = (
                "Ensure database access requires strong authentication and least-privilege credentials."
                if is_local
                else "Bind database listeners to localhost (127.0.0.1) or private VPC subnets. Protect with a firewall."
            )
            findings.append(
                create_finding(
                    title=f"Reachable Database Listener ({p_info['service']}) on Port {port}" if is_local else f"Directly Exposed Database Listener ({p_info['service']}) on Port {port}",
                    severity=Severity.HIGH.value,
                    category=Category.NETWORK_SECURITY.value,
                    description=db_desc,
                    evidence=f"Port {port}/TCP is OPEN.",
                    recommendation=db_rec,
                    owasp="A02:2025-Security Misconfiguration",
                    cwe="CWE-284",
                    cvss=7.5,
                )
            )

        # SMB
        if port in (139, 445):
            smb_desc = (
                "The service is reachable from the scanner's local environment and increases the local attack surface."
                if is_local
                else "SMB file sharing services exposed over the Internet are high-value targets for lateral movement and remote code execution exploits."
            )
            smb_rec = (
                "Ensure SMB sharing is strictly restricted to authorized local services and disable SMBv1."
                if is_local
                else "Block inbound SMB traffic (ports 139/445) from untrusted public networks using perimeter firewalls."
            )
            findings.append(
                create_finding(
                    title=f"Reachable Microsoft SMB Service on Port {port}" if is_local else f"Exposed Microsoft SMB Service on Port {port}",
                    severity=Severity.MEDIUM.value,
                    category=Category.NETWORK_SECURITY.value,
                    description=smb_desc,
                    evidence=f"Port {port}/TCP is OPEN.",
                    recommendation=smb_rec,
                    owasp="A02:2025-Security Misconfiguration",
                    cwe="CWE-284",
                    cvss=6.5,
                )
            )

    # General Open Ports Info
    if open_ports:
        port_summary = ", ".join(f"{p['port']} ({p['service']})" for p in open_ports)
        findings.append(
            create_finding(
                title=f"Network Port Discovery: {len(open_ports)} Open Ports Identified",
                severity=Severity.INFO.value,
                finding_type=FindingType.INFORMATIONAL.value,
                classification=FindingType.INFORMATIONAL.value,
                status=FindingStatus.CONFIRMED.value,
                verification_status=FindingStatus.CONFIRMED.value,
                category=Category.NETWORK_SECURITY.value,
                description=(
                    f"Identified {len(open_ports)} reachable TCP ports on target host. "
                    "This observation confirms open network surface and does not indicate an exploitable vulnerability."
                ),
                evidence=f"Open ports: {port_summary}",
                impact="Externally reachable services increase the attack surface and should be reviewed against the intended deployment architecture.",
                recommendation="Audit open ports regularly and disable any unneeded daemon services.",
                owasp="A02:2025-Security Misconfiguration",
                cwe="CWE-200",
                cvss=0.0,
                confidence=Confidence.HIGH.value,
            )
        )

    return open_ports, findings


def run_port_scan(
    target: str,
    port_range: Optional[str] = None,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute port discovery assessment against target."""
    start_time = time.time()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    data: Dict[str, Any] = {}

    try:
        scheme, hostname, port, path = parse_target_string(target)
    except Exception as e:
        return create_module_result(
            module_name="Port & Service Discovery",
            target=target,
            success=False,
            errors=[f"Target parsing failed: {e}"],
            execution_time_seconds=time.time() - start_time,
        )

    try:
        port_list = parse_port_range(port_range)
        # Keep socket connect timeout brief (max 0.6s) to ensure fast scans on firewalled hosts
        sock_timeout = min(float(timeout or 0.5), 0.6)
        open_ports, port_findings = scan_ports(
            hostname=hostname,
            ports=port_list,
            timeout=sock_timeout,
        )
        data["scanned_count"] = len(port_list)
        data["open_ports_count"] = len(open_ports)
        data["open_ports"] = open_ports
        findings.extend(port_findings)
    except Exception as e:
        logger.error(f"Port scanner error for {hostname}: {e}")
        errors.append(f"Port scan exception: {e}")

    duration = time.time() - start_time
    return create_module_result(
        module_name="Port & Service Discovery",
        target=target,
        success=len(data) > 0,
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
