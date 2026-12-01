"""Unit tests for Remediation Lifecycle Tracking."""

from __future__ import annotations

import pytest
from modules.common import create_finding
from modules.database_manager import DatabaseManager
from core.models import FindingType
from core.remediation import (
    REMEDIATION_LIBRARY,
    _TITLE_KEYWORDS,
    finding_remediation_keys,
    get_remediation_entry,
    remediation_key_for_finding,
)
from core.scan_plan import MODULE_TIMEOUT_SECONDS, get_module_timeout_seconds


def test_remediation_lifecycle_flow(test_db_manager: DatabaseManager):
    """Verify finding auto-enrollment in remediation tracker and status transitions."""
    scan_id = test_db_manager.create_assessment("https://example.com", "https://example.com/")

    f = create_finding(
        title="Missing CSP",
        severity="HIGH",
        category="Security Headers",
        description="CSP header is missing.",
        evidence="No CSP",
        recommendation="Add CSP",
        target="https://example.com",
    )
    test_db_manager.save_findings_batch(scan_id, [f])

    items = test_db_manager.list_remediation_items()
    assert len(items) >= 1
    fp = items[0]["finding_fingerprint"]
    assert items[0]["status"] == "OPEN"

    # Transition to IN_PROGRESS
    updated = test_db_manager.update_remediation_status(
        finding_fingerprint=fp,
        status="IN_PROGRESS",
        owner="security-eng@company.com",
        notes="Branch fix/csp-headers created.",
    )
    assert updated is True

    in_progress_items = test_db_manager.list_remediation_items(status="IN_PROGRESS")
    assert len(in_progress_items) == 1
    assert in_progress_items[0]["assigned_owner"] == "security-eng@company.com"

    # Resolve
    resolved = test_db_manager.update_remediation_status(
        finding_fingerprint=fp,
        status="RESOLVED",
        notes="Merged into production.",
        retest_result="Verified fixed.",
    )
    assert resolved is True

    resolved_items = test_db_manager.list_remediation_items(status="RESOLVED")
    assert len(resolved_items) == 1
    assert resolved_items[0]["resolved_at"] is not None


def test_every_finding_type_has_remediation():
    for finding_type in FindingType:
        entry = get_remediation_entry(finding_type.value)
        assert entry["explanation"]
        assert entry["fix"]
        assert entry["steps"]
        assert entry["example"]
        assert entry["nginx_example"]
        assert entry["apache_example"]
        assert entry["framework_example"]
        assert entry["verification"]
        assert entry["references"]
        assert finding_type.value in REMEDIATION_LIBRARY
        assert all(
            reference.startswith("https://cheatsheetseries.owasp.org/cheatsheets/")
            for reference in entry["references"]
        )


@pytest.mark.parametrize(
    ("title", "key", "required", "forbidden"),
    [
        ("Expired TLS/SSL Certificate", "expired_tls_certificate", ("renew", "openssl s_client", "fixture.test:443"), ("nosniff",)),
        ("Unencrypted HTTP Scheme in Use", "http_to_https_hsts", ("https", "hsts", "301"), ("cursor.execute", "select ")),
        ("Missing Content Security Policy", "missing_csp", ("content-security-policy", "default-src"), ("nosniff", "select ")),
        ("Missing X-Frame-Options", "missing_frame_protection", ("frame-ancestors", "x-frame-options"), ("nosniff",)),
        ("Missing X-Content-Type-Options", "missing_x_content_type_options", ("x-content-type-options", "nosniff"), ("content-security-policy",)),
        ("Missing Referrer-Policy", "missing_referrer_policy", ("referrer-policy", "strict-origin"), ("nosniff",)),
        ("Missing Permissions-Policy", "missing_permissions_policy", ("permissions-policy", "camera"), ("logging cheat sheet",)),
        ("Cookie Missing 'SameSite' Attribute", "cookie_missing_samesite", ("samesite", "secure"), ("nosniff",)),
        ("Web Server Version Information Disclosure", "server_version_disclosure", ("server_tokens off", "servertokens prod"), ("content-security-policy",)),
        ("Missing Standardized Vulnerability Disclosure Policy (RFC 9116 security.txt)", "missing_security_txt", ("rfc 9116", "contact", "expires"), ("logging cheat sheet",)),
        ("No WAF signature observed (not conclusive)", "no_waf_signature", ("optionally", "waf"), ("server_tokens off",)),
        ("Potentially Dangerous HTTP Methods Advertised", "dangerous_http_methods", ("allow:", "methods"), ("curl -x post",)),
        ("Known Vulnerability CVE-2026-1234 in Example Component", "known_component_vulnerability", ("upgrade", "vendor advisory"), ("pip show fixture.test",)),
    ],
)
def test_finding_specific_remediation_is_distinct_and_relevant(title, key, required, forbidden):
    assert remediation_key_for_finding(title) == key
    entry = get_remediation_entry("MISCONFIGURATION", title=title, target="https://fixture.test/")
    assert entry["remediation_key"] == key
    assert key in REMEDIATION_LIBRARY
    assert entry["nginx_example"]
    assert entry["apache_example"]
    assert entry["framework_example"]
    assert entry["verification"]
    assert entry["verification_command"]
    assert entry["references"]
    guidance = " ".join(
        str(entry[field])
        for field in (
            "fix",
            "nginx_example",
            "apache_example",
            "framework_example",
            "verification",
            "verification_command",
            "references",
        )
    ).lower()
    for phrase in required:
        assert phrase.lower() in guidance
    for phrase in forbidden:
        assert phrase.lower() not in guidance


def test_unknown_finding_still_has_optional_review_guidance():
    entry = get_remediation_entry(
        "OBSERVATION",
        title="Locally Observed Fixture Header Variant",
        target="http://127.0.0.1:8080/",
    )
    guidance = " ".join(
        str(entry[field])
        for field in ("fix", "nginx_example", "apache_example", "framework_example", "verification")
    ).lower()
    assert "review" in guidance
    assert "no remediation is required" not in guidance


def test_every_canonical_finding_key_has_its_own_remediation_entry():
    keys = finding_remediation_keys()
    required_terms = {
        "expired_tls_certificate": "renew",
        "tls_certificate_expiring_soon": "renew",
        "self_signed_tls_certificate": "self-signed",
        "tls_certificate_hostname_mismatch": "hostname",
        "weak_tls_certificate_signature": "signature",
        "deprecated_tls_protocol": "obsolete",
        "http_to_https_hsts": "https",
        "plaintext_http_only": "https",
        "weak_hsts": "strict-transport-security",
        "missing_hsts": "strict-transport-security",
        "missing_csp": "content-security-policy",
        "weak_csp": "unsafe",
        "missing_frame_protection": "frame-ancestors",
        "misconfigured_x_content_type_options": "nosniff",
        "missing_x_content_type_options": "nosniff",
        "missing_referrer_policy": "referrer-policy",
        "missing_permissions_policy": "permissions-policy",
        "cookie_missing_secure": "secure",
        "cookie_missing_httponly": "httponly",
        "cookie_missing_samesite": "samesite",
        "server_version_disclosure": "version",
        "security_txt_present": "security.txt",
        "malformed_security_txt": "contact",
        "security_txt_missing_expires": "expires",
        "security_txt_expired": "expired",
        "missing_security_txt": "rfc 9116",
        "no_waf_signature": "waf",
        "waf_detected": "waf",
        "http_trace_enabled": "trace",
        "dangerous_http_methods": "methods",
        "cors_misconfiguration": "cors",
        "third_party_sri_missing": "integrity",
        "email_spf": "spf",
        "email_dmarc": "dmarc",
        "exposed_client_secret": "rotate",
        "known_component_vulnerability": "upgrade",
        "exposed_database_service": "database",
        "insecure_telnet": "telnet",
        "exposed_smb_service": "smb",
        "network_port_discovery": "listener",
        "exposed_staging_subdomain": "staging",
        "threat_intel_blocklist": "reputation",
        "ip_reputation_observation": "reputation",
        "sensitive_directory_disclosure": "robots.txt",
        "cms_endpoint_exposure": "diagnostic",
        "subdomain_inventory": "hostname",
        "api_documentation_exposure": "documentation",
        "exposed_sensitive_file": "artifact",
        "wordpress_rest_api_user_enumeration": "permission_callback",
        "wordpress_xmlrpc_interface": "xml-rpc",
        "spring_actuator_env_exposure": "actuator/env",
        "spring_actuator_heapdump_exposure": "heapdump",
        "laravel_log_exposure": "storage/logs",
        "exposed_git_repository": ".git",
        "exposed_environment_file": ".env",
        "exposed_ds_store": ".ds_store",
        "exposed_phpinfo": "phpinfo",
        "exposed_server_status": "mod_status",
        "exposed_backup_archive": "backup",
        "exposed_sqlite_database": "sqlite",
        "exposed_api_specification": "swagger",
        "protected_sensitive_endpoint": "403",
        "interactive_api_documentation": "interactive",
        "raw_openapi_specification": "openapi",
        "html_comment_information_disclosure": "comment",
        "exposed_aws_access_key": "aws",
        "exposed_google_api_key": "google",
        "exposed_stripe_secret_key": "stripe",
        "exposed_github_token": "github",
    }
    assert keys
    assert len(keys) == len(set(keys))
    assert set(keys) == set(required_terms)
    for fragments, key in _TITLE_KEYWORDS:
        assert remediation_key_for_finding(fragments[0]) == key, fragments
    example_sets = []
    for key in keys:
        entry = REMEDIATION_LIBRARY[key]
        assert all(entry.get(field) for field in (
            "fix",
            "nginx_example",
            "apache_example",
            "framework_example",
            "verification",
            "verification_command",
            "references",
        )), key
        guidance = " ".join(
            str(entry[field])
            for field in ("fix", "nginx_example", "apache_example", "framework_example")
        ).lower()
        assert required_terms[key] in guidance, key
        example_sets.append(tuple(
            str(entry[field])
            for field in ("nginx_example", "apache_example", "framework_example")
        ))
    assert len(example_sets) == len(set(example_sets))


def test_module_timeout_can_be_overridden_by_environment(monkeypatch):
    assert MODULE_TIMEOUT_SECONDS["Content & Directory Discovery"] == 45
    assert MODULE_TIMEOUT_SECONDS["Reconnaissance & OSINT"] == 30
    assert MODULE_TIMEOUT_SECONDS["API & GraphQL Security"] == 30
    assert MODULE_TIMEOUT_SECONDS["Email Security & Anti-Spoofing"] == 20
    assert MODULE_TIMEOUT_SECONDS["Threat Intelligence & Reputation"] == 15
    monkeypatch.setenv("MODULE_TIMEOUT_API_GRAPHQL_SECURITY", "42")
    assert get_module_timeout_seconds("API & GraphQL Security") == 42
    assert get_module_timeout_seconds(
        "API & GraphQL Security",
        {"API & GraphQL Security": 12},
    ) == 12
    monkeypatch.setenv("MODULE_TIMEOUT_API_GRAPHQL_SECURITY", "0")
    with pytest.raises(ValueError, match="must be greater than zero"):
        get_module_timeout_seconds("API & GraphQL Security")
