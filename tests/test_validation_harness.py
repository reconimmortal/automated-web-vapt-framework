import importlib.util
import json
from pathlib import Path
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "tests" / "validation" / "run_validation.py"
SPEC = importlib.util.spec_from_file_location("webvapt_validation_harness", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
validation = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = validation
SPEC.loader.exec_module(validation)


def test_ground_truth_has_only_misconfigured_and_clean_fixture_modes():
    ground_truth = json.loads(validation.GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    assert set(ground_truth) == {"description", "misconfigured", "clean"}
    assert ground_truth["misconfigured"]
    assert ground_truth["clean"] == []


def test_validation_metrics_count_detection_misses_and_clean_mode_false_positives():
    expected = {"misconfigured": {"missing_hsts"}, "clean": set()}
    detected = {"misconfigured": {"missing_hsts"}, "clean": {"missing_hsts"}}

    metrics = validation.calculate_metrics(expected, detected)["missing_hsts"]

    assert metrics == {
        "detected": 1,
        "missed": 0,
        "false_positives": 1,
        "precision": 0.5,
        "recall": 1.0,
    }


def test_validation_harness_blocks_non_loopback_requests():
    guard = validation._local_http_guard(lambda *_args, **_kwargs: pytest.fail("HTTP request escaped guard"))

    with pytest.raises(RuntimeError, match="blocked non-loopback HTTP request"):
        guard(None, "GET", "https://example.com/")

    with pytest.raises(RuntimeError, match="blocked non-loopback socket traffic"):
        validation._assert_loopback_address(("203.0.113.10", 443))


@pytest.mark.parametrize(
    ("finding", "expected"),
    [
        ({"title": "Missing Strict Transport Security header"}, "missing_hsts"),
        ({"title": "Dangerous HTTP methods advertised"}, "dangerous_http_methods_advertised"),
        ({"title": "Server version disclosure"}, "server_banner_disclosure"),
        ({"title": "No matching fixture label"}, None),
    ],
)
def test_fixture_finding_classifier(finding, expected):
    assert validation.classify_finding(finding) == expected
