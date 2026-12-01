from pathlib import Path

import pytest

from core.retest import compare_retest_assessments
from modules.report_generator import generate_retest_report_pdf


def _assessment(identifier, target="http://127.0.0.1:8080/", status="COMPLETE"):
    return {
        "id": identifier,
        "target": target,
        "normalized_url": target,
        "status": "COMPLETED",
        "assessment_status": status,
    }


def test_retest_matches_stable_fingerprints_and_labels_fixed_still_open_and_new(tmp_path):
    before_findings = [
        {"fingerprint": "stable-open", "title": "Open issue", "severity": "MEDIUM"},
        {
            "fingerprint": "stable-fixed",
            "title": "Fixed issue",
            "severity": "LOW",
            "source_modules": ["Security Headers & Cookies"],
        },
    ]
    after_findings = [
        {"fingerprint": "stable-open", "title": "Open issue", "severity": "MEDIUM"},
        {"fingerprint": "new-issue", "title": "New issue", "severity": "LOW"},
    ]

    comparison = compare_retest_assessments(
        _assessment("before"),
        _assessment("after"),
        before_findings,
        after_findings,
        [{"module_name": "Security Headers & Cookies", "status": "SUCCESS"}],
    )

    assert comparison["counts"] == {"Fixed": 1, "Still open": 1, "New": 1}
    assert {item["fingerprint"]: item["retest_status"] for item in comparison["items"]} == {
        "stable-open": "Still open",
        "stable-fixed": "Fixed",
        "new-issue": "New",
    }
    report_path = generate_retest_report_pdf(
        comparison,
        _assessment("before"),
        _assessment("after"),
        output_path=tmp_path / "retest.pdf",
    )
    assert Path(report_path).read_bytes()[:5] == b"%PDF-"


def test_retest_rejects_different_targets():
    with pytest.raises(ValueError, match="same normalized target"):
        compare_retest_assessments(
            _assessment("before", "http://127.0.0.1:8080/"),
            _assessment("after", "http://127.0.0.1:8081/"),
            [],
            [],
            [],
        )


def test_retest_does_not_call_finding_fixed_when_source_module_did_not_succeed():
    with pytest.raises(ValueError, match="source modules did not succeed"):
        compare_retest_assessments(
            _assessment("before"),
            _assessment("after", status="PARTIAL"),
            [{
                "fingerprint": "old-finding",
                "title": "Old finding",
                "source_modules": ["Security Headers & Cookies"],
            }],
            [],
            [{"module_name": "Security Headers & Cookies", "status": "NOT RUN"}],
        )
