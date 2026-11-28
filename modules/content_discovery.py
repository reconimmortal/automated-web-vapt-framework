"""Content and Sensitive File Discovery Module for Web VAPT Framework.

Discovers exposed administrative endpoints, version control artifacts (.git, .env),
database dumps, and server status files with intelligent soft-404 false-positive filtering.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple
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
from modules.target_validator import build_target_url, normalize_target


# Targeted sensitive path dictionary with strict validation constraints
SENSITIVE_PATHS: List[Dict[str, Any]] = [
    {
        "path": "/.git/HEAD",
        "expected_body": "ref: refs/",
        "is_binary": False,
        "title": "Exposed Git Repository Metadata (.git/HEAD)",
        "severity": Severity.HIGH.value,
        "category": Category.INFORMATION_DISCLOSURE.value,
        "description": "The .git directory is accessible to the public, allowing attackers to reconstruct the entire source code repository and commit history.",
        "recommendation": "Block web server access to dotfiles (.git, .env) in web server configuration.",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-538",
        "cvss": 7.5,
    },
    {
        "path": "/.env",
        "expected_body": "=",
        "is_binary": False,
        "title": "Exposed Environment Configuration File (.env)",
        "severity": Severity.CRITICAL.value,
        "category": Category.INFORMATION_DISCLOSURE.value,
        "description": "The application's .env file is publicly exposed, leaking API secrets, database credentials, and secret encryption keys.",
        "recommendation": "Immediately restrict access to .env files and rotate all exposed secrets and database credentials.",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-526",
        "cvss": 9.1,
    },
    {
        "path": "/.DS_Store",
        "expected_body": None,
        "is_binary": True,
        "magic_bytes": b"\x00\x00\x00\x01",
        "title": "Exposed macOS .DS_Store File",
        "severity": Severity.LOW.value,
        "category": Category.INFORMATION_DISCLOSURE.value,
        "description": "A .DS_Store file is exposed, disclosing hidden file names and directory layout to unauthorized users.",
        "recommendation": "Configure web server to deny requests to .DS_Store files.",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-538",
        "cvss": 3.7,
    },
    {
        "path": "/phpinfo.php",
        "expected_body": "PHP Version",
        "is_binary": False,
        "title": "Exposed PHP Information Script (phpinfo.php)",
        "severity": Severity.MEDIUM.value,
        "category": Category.INFORMATION_DISCLOSURE.value,
        "description": "A phpinfo.php diagnostic script is publicly reachable, revealing PHP environment variables, module versions, and server configuration.",
        "recommendation": "Delete the phpinfo.php diagnostic file from production web roots.",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-200",
        "cvss": 5.3,
    },
    {
        "path": "/server-status",
        "expected_body": "Apache Server Status",
        "is_binary": False,
        "title": "Exposed Apache Server Status Page",
        "severity": Severity.MEDIUM.value,
        "category": Category.INFORMATION_DISCLOSURE.value,
        "description": "The Apache mod_status page is accessible, exposing active client IPs, requested URLs, and server CPU metrics.",
        "recommendation": "Restrict /server-status access to local loopback (Require local) in Apache configuration.",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-200",
        "cvss": 5.3,
    },
    {
        "path": "/backup.zip",
        "expected_body": None,
        "is_binary": True,
        "magic_bytes": b"PK",
        "title": "Exposed Backup Archive (backup.zip)",
        "severity": Severity.HIGH.value,
        "category": Category.INFORMATION_DISCLOSURE.value,
        "description": "A backup archive file is publicly accessible, potentially containing full source code and database backups.",
        "recommendation": "Remove backup archives from the public web root and store them in secure, private backup repositories.",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-530",
        "cvss": 7.5,
    },
    {
        "path": "/database.sqlite",
        "expected_body": "SQLite format 3",
        "is_binary": True,
        "magic_bytes": b"SQLite format 3",
        "title": "Exposed SQLite Database File",
        "severity": Severity.CRITICAL.value,
        "category": Category.INFORMATION_DISCLOSURE.value,
        "description": "A live SQLite database file is directly downloadable from the web root, exposing all application tables and user data.",
        "recommendation": "Move database files outside of the web root directory.",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-530",
        "cvss": 9.1,
    },
    {
        "path": "/swagger.json",
        "expected_body": "swagger",
        "is_binary": False,
        "title": "Exposed Swagger / OpenAPI Specification",
        "severity": Severity.INFO.value,
        "category": Category.CONTENT_DISCOVERY.value,
        "description": "An OpenAPI / Swagger specification is publicly accessible, revealing complete REST API endpoints and parameter schemas.",
        "recommendation": "Ensure all exposed API endpoints enforce robust authentication and authorization.",
        "owasp": "A01:2025-Broken Access Control",
        "cwe": "CWE-200",
        "cvss": 2.0,
    },
    {
        "path": "/.well-known/security.txt",
        "expected_body": "Contact:",
        "is_binary": False,
        "title": "Security.txt Contact Policy Discovered",
        "severity": Severity.INFO.value,
        "category": Category.CONTENT_DISCOVERY.value,
        "description": "A valid RFC 9116 security.txt contact policy file was discovered.",
        "recommendation": "Maintain up-to-date vulnerability disclosure contact information.",
        "owasp": "A02:2025-Security Misconfiguration",
        "cwe": "CWE-200",
        "cvss": 0.0,
    },
]


def detect_soft_404(base_url: str, session: Any) -> Tuple[bool, int, str]:
    """Detect if the server returns soft-404 (status 200 on non-existent random pages)."""
    random_path = f"vapt_test_probe_non_existent_{uuid.uuid4().hex[:10]}"
    test_url = build_target_url(base_url, random_path)

    try:
        resp = safe_request("GET", test_url, session=session, timeout=config.DEFAULT_TIMEOUT)
        if resp is not None and resp.status_code == 200:
            if hasattr(resp, "content") and isinstance(resp.content, (bytes, bytearray)):
                content_bytes = bytes(resp.content)
            elif hasattr(resp, "text") and isinstance(resp.text, str):
                content_bytes = resp.text.encode("utf-8", errors="ignore")
            else:
                content_bytes = b"catchall"
            content_hash = hashlib.md5(content_bytes).hexdigest()
            return True, len(content_bytes), content_hash
    except Exception:
        pass

    return False, 0, ""


def is_valid_file_hit(item: Dict[str, Any], resp: Any, is_soft_404: bool, baseline_len: int, baseline_hash: str) -> bool:
    """Strictly validate whether a 200 OK response is a genuine hit or a false positive."""
    if resp is None or resp.status_code != 200:
        return False

    content_type = resp.headers.get("Content-Type", "").lower()
    body_text = resp.text
    raw_content = resp.content

    # Filter out soft-404 catch-all pages
    if is_soft_404:
        current_hash = hashlib.md5(raw_content).hexdigest()
        if current_hash == baseline_hash or abs(len(raw_content) - baseline_len) < 80:
            return False

    # Check for HTML 404 indicators embedded in 200 OK responses
    if "text/html" in content_type:
        error_indicators = ["404 not found", "page not found", "<title>404", "cannot get", "not found</title>"]
        if any(indicator in body_text.lower() for indicator in error_indicators):
            return False

    # Binary file validation
    if item.get("is_binary"):
        # Binary files must not return HTML content
        if "text/html" in content_type and not item.get("allow_html"):
            return False
        # Validate magic bytes if defined
        magic = item.get("magic_bytes")
        if magic:
            if isinstance(magic, bytes) and not raw_content.startswith(magic):
                # For DS_Store, also check if Bud1 appears in the first 32 bytes
                if item["path"] == "/.DS_Store" and b"Bud1" in raw_content[:32]:
                    pass
                else:
                    return False

    # Specific file validations
    path = item["path"]

    if path == "/.env":
        # .env must not be an HTML document and must contain key-value definitions
        if "<html" in body_text.lower() or "<!doctype" in body_text.lower():
            return False
        if "=" not in body_text:
            return False

    if path == "/.git/HEAD":
        if "ref: refs/" not in body_text:
            return False

    if path == "/phpinfo.php":
        if "php version" not in body_text.lower():
            return False

    if path == "/server-status":
        if "apache server status" not in body_text.lower():
            return False

    if path == "/swagger.json":
        if "swagger" not in body_text.lower() and "openapi" not in body_text.lower():
            return False

    if path == "/.well-known/security.txt":
        if "contact:" not in body_text.lower():
            return False

    return True


def discover_content(
    base_url: str,
    session: Optional[Any] = None,
    timeout: Optional[int] = None,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Scan target for common sensitive files and exposed endpoints with soft-404 filtering."""
    data: Dict[str, Any] = {"accessible_paths": [], "probed_count": 0}
    findings: List[Dict[str, Any]] = []
    req_session = session or create_safe_session(timeout=timeout or config.DEFAULT_TIMEOUT)

    # 1. Check for soft-404 catch-all
    is_soft_404, baseline_len, baseline_hash = detect_soft_404(base_url, req_session)
    data["is_soft_404_catch_all"] = is_soft_404

    # 2. Probe dictionary paths (preserve application subpath)
    for item in SENSITIVE_PATHS:
        target_path = item["path"]
        probe_url = build_target_url(base_url, target_path)
        data["probed_count"] += 1

        try:
            resp = safe_request("GET", probe_url, session=req_session, timeout=timeout or config.DEFAULT_TIMEOUT)
            if resp is not None and resp.status_code in (200, 301, 302, 403):
                if resp.status_code == 200:
                    if is_valid_file_hit(item, resp, is_soft_404, baseline_len, baseline_hash):
                        data["accessible_paths"].append({
                            "path": target_path,
                            "status_code": 200,
                            "content_length": len(resp.content),
                        })
                        findings.append(
                            create_finding(
                                title=item["title"],
                                severity=item["severity"],
                                category=item["category"],
                                description=item["description"],
                                evidence=f"Path '{target_path}' returned HTTP 200 OK ({len(resp.content)} bytes). Preview: {resp.text[:100]}...",
                                recommendation=item["recommendation"],
                                owasp=item["owasp"],
                                cwe=item["cwe"],
                                cvss=item["cvss"],
                                confidence=Confidence.HIGH.value,
                            )
                        )
                elif resp.status_code == 403 and target_path in ("/.git/HEAD", "/.env", "/database.sqlite"):
                    data["accessible_paths"].append({
                        "path": target_path,
                        "status_code": 403,
                        "content_length": len(resp.content),
                    })
                    findings.append(
                        create_finding(
                            title=f"Protected Sensitive Endpoint Discovered ({target_path})",
                            severity=Severity.INFO.value,
                            category=Category.INFORMATION_DISCLOSURE.value,
                            description=f"The sensitive path '{target_path}' exists and returned HTTP 403 Forbidden.",
                            evidence=f"GET {target_path} -> HTTP 403",
                            recommendation="Ensure access controls cannot be bypassed via header forgery or alternate paths.",
                            owasp=item["owasp"],
                            cwe=item["cwe"],
                            cvss=2.0,
                            confidence=Confidence.HIGH.value,
                        )
                    )

        except Exception as e:
            pass

    return data, findings


def run_content_discovery(target: str, timeout: Optional[int] = None) -> Dict[str, Any]:
    """Execute content discovery assessment against target."""
    start_time = time.time()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    data: Dict[str, Any] = {}

    normalized_url = normalize_target(target)
    session = create_safe_session(timeout=timeout or config.DEFAULT_TIMEOUT)

    try:
        # Check baseline target reachability
        base_resp = safe_request(
            "GET",
            normalized_url,
            session=session,
            timeout=timeout or (config.CONNECT_TIMEOUT, config.READ_TIMEOUT),
        )
        if base_resp is None:
            diag_err = getattr(session, "last_error", None) or f"HTTP connection to {normalized_url} failed."
            errors.append(diag_err)
            return create_module_result(
                module_name="Content & Directory Discovery",
                target=target,
                success=False,
                status="FAILED",
                data=data,
                findings=[],
                errors=errors,
                execution_time_seconds=time.time() - start_time,
            )

        disc_data, disc_findings = discover_content(
            normalized_url, session=session, timeout=timeout or config.DEFAULT_TIMEOUT
        )
        data = disc_data
        findings.extend(disc_findings)
    except Exception as e:
        errors.append(f"Content discovery exception: {e}")

    duration = time.time() - start_time
    is_success = len(errors) == 0 and len(data) > 0
    mod_status = "SUCCESS" if is_success else "WARNING"
    return create_module_result(
        module_name="Content & Directory Discovery",
        target=target,
        success=is_success,
        status=mod_status,
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
