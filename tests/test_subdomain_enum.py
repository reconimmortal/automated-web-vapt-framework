"""Unit tests for Subdomain Enumeration module."""

from unittest.mock import MagicMock
import pytest
from modules.subdomain_enum import (
    enumerate_subdomains,
    resolve_subdomain,
    run_subdomain_enumeration,
)


def test_enumerate_subdomains_detects_staging(mocker):
    def mock_resolve(sub, timeout):
        if sub.startswith("dev.") or sub.startswith("staging."):
            return {"subdomain": sub, "ips": ["198.51.100.10"]}
        if sub.startswith("www."):
            return {"subdomain": sub, "ips": ["93.184.216.34"]}
        return None

    mocker.patch("modules.subdomain_enum.resolve_subdomain", side_effect=mock_resolve)

    discovered, findings = enumerate_subdomains("example.com", subdomain_list=["www", "dev", "staging", "api"])
    assert len(discovered) == 3
    titles = [f["title"] for f in findings]
    assert any("Development / Staging Subdomain" in t for t in titles)


def test_run_subdomain_enumeration_ip_skipped():
    res = run_subdomain_enumeration("127.0.0.1")
    assert res["success"] is True
    assert "skipped" in res["data"].get("notice", "")


def test_subdomain_enumeration_requires_explicit_scope(mocker):
    resolve = mocker.patch("modules.subdomain_enum.resolve_subdomain")

    result = run_subdomain_enumeration("https://example.com/")

    assert result["status"] == "NOT_APPLICABLE"
    resolve.assert_not_called()


def test_subdomain_candidates_respect_wildcard_and_exclusions(mocker):
    mock_resolve = mocker.patch(
        "modules.subdomain_enum.resolve_subdomain",
        side_effect=lambda sub, timeout: {"subdomain": sub, "ips": ["192.0.2.10"]},
    )
    profile = {
        "in_scope_domains": ["*.example.com"],
        "out_of_scope": ["staging.example.com"],
    }

    discovered, _ = enumerate_subdomains(
        "example.com",
        subdomain_list=["www", "staging"],
        scope_profile=profile,
    )

    assert [entry["subdomain"] for entry in discovered] == ["www.example.com"]
    assert mock_resolve.call_count == 1
