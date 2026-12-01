from core.risk_engine import calculate_risk_profile
from core.scan_plan import CORE_MODULES
from modules.database_manager import DatabaseManager


def test_human_review_is_target_scoped_and_excluded_from_posture_score(tmp_path):
    database = DatabaseManager(tmp_path / "reviews.sqlite3")
    target = "http://127.0.0.1:8080/"
    assessment_id = database.create_assessment(target, target)
    database.save_finding(assessment_id, {
        "target": target,
        "fingerprint": "stable-review-fingerprint",
        "title": "Sample low finding",
        "severity": "LOW",
        "category": "Security Headers",
        "description": "Fixture finding.",
        "evidence": "X-Example: absent",
        "recommendation": "Review the header configuration.",
        "source_modules": ["Security Headers & Cookies"],
    })

    original = database.get_findings(assessment_id)
    complete_modules = [
        {"module_name": name, "status": "SUCCESS", "errors": []}
        for name in CORE_MODULES
    ]
    assert calculate_risk_profile(original, complete_modules)["low_count"] == 1

    database.save_finding_review(
        target,
        "stable-review-fingerprint",
        "FALSE_POSITIVE",
        "Reviewer One",
        "Verified this control is intentionally handled by the application.",
    )
    reviewed = database.get_findings(assessment_id)
    profile = calculate_risk_profile(reviewed, complete_modules)

    assert reviewed[0]["human_review_decision"] == "FALSE_POSITIVE"
    assert reviewed[0]["human_review_reviewer"] == "Reviewer One"
    assert reviewed[0]["human_review_note"].startswith("Verified")
    assert reviewed[0]["reviewed_by_human"] is True
    assert profile["low_count"] == 0
    assert profile["in_scope_count"] == 0
    assert profile["suppressed_count"] == 1
    assert profile["security_score"] == 100.0

    database.save_finding_review(
        target,
        "stable-review-fingerprint",
        "ACCEPTED_RISK",
        "Reviewer Two",
        "The owner accepted the documented residual risk.",
    )
    accepted_risk = database.get_findings(assessment_id)[0]
    assert accepted_risk["human_review_decision"] == "ACCEPTED_RISK"
    assert accepted_risk["human_review_reviewer"] == "Reviewer Two"
    assert calculate_risk_profile([accepted_risk], complete_modules)["low_count"] == 0

    other_target_findings = database.apply_finding_reviews(
        [{
            "target": "http://127.0.0.1:8081/",
            "fingerprint": "stable-review-fingerprint",
        }]
    )
    assert "human_review_decision" not in other_target_findings[0]


def test_human_review_requires_reviewer_note_and_supported_decision(tmp_path):
    database = DatabaseManager(tmp_path / "review-validation.sqlite3")
    for decision, reviewer, note in (
        ("FALSE_POSITIVE", "", "Note"),
        ("ACCEPTED_RISK", "Reviewer", ""),
        ("OTHER", "Reviewer", "Note"),
    ):
        try:
            database.save_finding_review(
                "http://127.0.0.1:8080/",
                "fingerprint",
                decision,
                reviewer,
                note,
            )
        except ValueError:
            pass
        else:
            raise AssertionError("Invalid human review input was accepted.")
