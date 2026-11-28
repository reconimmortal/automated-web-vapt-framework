from unittest.mock import MagicMock

from modules.http_methods import audit_http_methods, run_http_methods_audit


def test_http_methods_uses_only_read_only_verbs(mocker):
    observed_methods = []

    def mock_safe_request(method, url, **kwargs):
        observed_methods.append(method)
        response = MagicMock()
        response.status_code = 200 if method in ("OPTIONS", "TRACE") else 405
        response.headers = {"Allow": "GET, PUT, DELETE"} if method == "OPTIONS" else {
            "Content-Type": "message/http"
        }
        response.text = "TRACE / HTTP/1.1\r\n" if method == "TRACE" else ""
        return response

    mocker.patch("modules.http_methods.safe_request", side_effect=mock_safe_request)
    data, findings = audit_http_methods("http://127.0.0.1:8080")

    assert set(observed_methods) <= {"OPTIONS", "GET", "HEAD", "TRACE"}
    assert "PUT" in data["all_detected_methods"]
    assert "DELETE" in data["all_detected_methods"]
    advertised = next(f for f in findings if "Advertised" in f["title"])
    assert advertised["confidence"] == "LOW"
    assert advertised["severity"] == "INFO"


def test_run_http_methods_audit_safe(mocker):
    mock_resp = MagicMock()
    mock_resp.status_code = 405
    mock_resp.headers = {"Allow": "GET, POST"}
    mock_resp.text = ""

    mocker.patch("modules.http_methods.safe_request", return_value=mock_resp)
    res = run_http_methods_audit("http://127.0.0.1:8080")
    assert res["success"] is True
