"""Unit tests for API Security & GraphQL Introspection module."""

from unittest.mock import MagicMock
import pytest
from modules.api_auditor import (
    audit_api_documentation_endpoints,
    audit_graphql_endpoints,
    run_api_security_audit,
)


def test_audit_graphql_endpoint_discovery_is_read_only(mocker):
    methods = []
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mocker.patch(
        "modules.api_auditor.safe_request",
        side_effect=lambda method, *args, **kwargs: (methods.append(method), mock_resp)[1],
    )

    endpoints, findings = audit_graphql_endpoints("https://example.com", None)
    assert len(endpoints) > 0
    assert findings == []
    assert set(methods) == {"GET"}


def test_audit_api_documentation_endpoints(mocker):
    def mock_safe_request(method, url, **kwargs):
        if "swagger-ui" in url:
            resp = MagicMock()
            resp.status_code = 200
            resp.text = "<html><head><title>Swagger UI</title></head></html>"
            return resp
        resp = MagicMock()
        resp.status_code = 404
        resp.text = "Not Found"
        return resp

    mocker.patch("modules.api_auditor.safe_request", side_effect=mock_safe_request)

    exposed, findings = audit_api_documentation_endpoints("https://example.com", None)
    assert len(exposed) > 0
    assert any("Interactive API Documentation" in f["title"] for f in findings)


def test_run_api_security_audit(mocker):
    mock_resp = MagicMock(status_code=200, text="OK")
    mock_resp.json.return_value = {}
    mocker.patch("modules.api_auditor.safe_request", return_value=mock_resp)
    mocker.patch("modules.api_auditor.audit_graphql_endpoints", return_value=([], []))
    mocker.patch("modules.api_auditor.audit_api_documentation_endpoints", return_value=([], []))

    res = run_api_security_audit("https://example.com")
    assert res["success"] is True
