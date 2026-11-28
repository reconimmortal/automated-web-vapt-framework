"""Unit tests for WAF & Defense Detection module."""

from unittest.mock import MagicMock
import pytest
from modules.waf_detector import detect_waf_from_response, run_waf_detection


def test_detect_waf_from_response_cloudflare():
    headers = {"Server": "cloudflare", "cf-ray": "8b9213456789abcd-IAD"}
    cookies = {"__cfduid": "d1234"}
    body = "<html><body>Protected</body></html>"

    match = detect_waf_from_response(headers, cookies, body)
    assert match is not None
    assert match[0] == "Cloudflare"


def test_detect_waf_from_response_aws_waf():
    headers = {"x-amzn-requestid": "12345678"}
    cookies = {"aws-waf-token": "token123"}
    body = "<html><body>AWS Site</body></html>"

    match = detect_waf_from_response(headers, cookies, body)
    assert match is not None
    assert match[0] == "AWS WAF"


def test_run_waf_detection_unprotected(mocker):
    mock_resp = MagicMock()
    mock_resp.headers = {"Server": "Apache"}
    mock_resp.cookies.get_dict.return_value = {}
    mock_resp.text = "<html><body>Apache Site</body></html>"
    mock_resp.status_code = 200

    mocker.patch("modules.waf_detector.safe_request", return_value=mock_resp)

    res = run_waf_detection("https://example.com")
    assert res["success"] is True
    assert res["data"]["waf_detected"] is False
    no_signature = next(f for f in res["findings"] if "No WAF signature observed" in f["title"])
    assert no_signature["confidence"] == "LOW"
    assert no_signature["severity"] == "INFO"


def test_run_waf_detection_does_not_send_active_probe(mocker):
    """WAF detection inspects only the baseline response."""
    requested_urls = []

    def mock_safe_request(method, url, **kwargs):
        requested_urls.append(url)
        resp = MagicMock()
        resp.status_code = 200
        resp.headers = {"Server": "Protected"}
        resp.cookies.get_dict.return_value = {}
        resp.text = "Normal Home"
        return resp

    mocker.patch("modules.waf_detector.safe_request", side_effect=mock_safe_request)

    res = run_waf_detection("https://example.com")
    assert res["success"] is True
    assert requested_urls == ["https://example.com/"]
    assert res["data"]["waf_detected"] is False


def test_run_waf_detection_network_failure(mocker):
    """Verify that network timeout or connection failure does NOT emit a 'No WAF' finding."""
    mocker.patch("modules.waf_detector.safe_request", return_value=None)

    res = run_waf_detection("https://unreachable-host.example")
    assert res["success"] is False
    assert len(res["errors"]) > 0
    assert len(res["findings"]) == 0
