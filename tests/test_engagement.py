from datetime import datetime, timezone

from core.engagement import validate_engagement_profile


def _client_profile():
    return {
        "name": "Local authorized lab",
        "type": "Client engagement",
        "operator": "Test operator",
        "in_scope_domains": [],
        "in_scope_ips": ["127.0.0.1"],
        "out_of_scope": [],
        "authorization_reference": "Written lab authorization",
        "window_start": "2025-01-01",
        "window_end": "2025-12-31",
        "request_rate_limit": 1.0,
    }


def test_refuses_target_outside_exact_in_scope_list():
    valid, reason = validate_engagement_profile(
        _client_profile(),
        "http://127.0.0.2/",
        now=datetime(2025, 6, 1, tzinfo=timezone.utc),
    )
    assert not valid
    assert "not in the engagement's in-scope list" in reason


def test_refuses_scan_outside_testing_window():
    valid, reason = validate_engagement_profile(
        _client_profile(),
        "http://127.0.0.1/",
        now=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    assert not valid
    assert "outside the authorized testing window" in reason


def test_requires_written_authorization_for_client_work():
    profile = _client_profile()
    profile["authorization_reference"] = ""
    valid, reason = validate_engagement_profile(
        profile,
        "http://127.0.0.1/",
        now=datetime(2025, 6, 1, tzinfo=timezone.utc),
    )
    assert not valid
    assert "Written-authorization reference is required" in reason
