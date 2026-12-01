import pytest
from core.scan_plan import CORE_MODULES
from modules.risk_engine import calculate_risk_profile, deduplicate_findings


def test_deduplicate_findings_with_source_modules():
    findings = [
        {"title": "Missing HSTS", "category": "Security Headers", "evidence": "Short", "source_modules": ["headers_cookies"]},
        {"title": "Missing HSTS", "category": "Security Headers", "evidence": "Much longer evidence string", "source_modules": ["vuln_prober"]},
        {"title": "Missing CSP", "category": "Security Headers", "evidence": "CSP", "source_modules": ["headers_cookies"]},
    ]
    deduped = deduplicate_findings(findings)
    assert len(deduped) == 2
    hsts_finding = [f for f in deduped if f["title"] == "Missing HSTS"][0]
    assert hsts_finding["evidence"] == "Much longer evidence string"
    assert "headers_cookies" in hsts_finding["source_modules"]
    assert "vuln_prober" in hsts_finding["source_modules"]


def test_risk_engine_no_findings():
    profile = calculate_risk_profile([])
    assert profile["total_findings"] == 0
    assert profile["risk_score"] == 0.0
    assert profile["security_score"] is None
    assert profile["level"] == "INFO"
    assert profile["finding_counts"]["CRITICAL"] == 0
    assert profile["finding_counts"]["HIGH"] == 0
    assert profile["finding_counts"]["MEDIUM"] == 0
    assert profile["finding_counts"]["LOW"] == 0
    assert profile["finding_counts"]["INFO"] == 0


def test_risk_engine_one_low():
    findings = [{"title": "Info Disclosure", "severity": "LOW", "category": "Info"}]
    profile = calculate_risk_profile(findings)
    assert profile["level"] == "LOW"
    assert profile["score"] == 1.0
    assert profile["security_score"] is None
    assert profile["finding_counts"]["LOW"] == 1


def test_risk_engine_one_medium():
    findings = [{"title": "Missing CSP", "severity": "MEDIUM", "category": "Headers"}]
    profile = calculate_risk_profile(findings)
    assert profile["level"] == "MEDIUM"
    assert profile["score"] == 4.0
    assert profile["security_score"] is None
    assert profile["finding_counts"]["MEDIUM"] == 1


def test_risk_engine_one_high():
    findings = [{"title": "SQL Injection Warning", "severity": "HIGH", "category": "Injection"}]
    profile = calculate_risk_profile(findings)
    assert profile["level"] == "HIGH"
    assert profile["score"] == 7.0
    assert profile["security_score"] is None
    assert profile["finding_counts"]["HIGH"] == 1


def test_risk_engine_one_critical():
    findings = [{"title": "RCE via Deserialization", "severity": "CRITICAL", "category": "Injection"}]
    profile = calculate_risk_profile(findings)
    assert profile["level"] == "CRITICAL"
    assert profile["score"] == 10.0
    assert profile["security_score"] is None
    assert profile["finding_counts"]["CRITICAL"] == 1


def test_risk_engine_mixed_findings():
    findings = [
        {"title": "Critical Bug", "severity": "CRITICAL", "category": "Injection"},
        {"title": "High Bug", "severity": "HIGH", "category": "Auth"},
        {"title": "Medium Bug", "severity": "MEDIUM", "category": "Headers"},
        {"title": "Low Bug", "severity": "LOW", "category": "Info"},
    ]
    profile = calculate_risk_profile(findings)
    assert profile["total_findings"] == 4
    assert profile["level"] == "CRITICAL"
    # Raw risk: 10*1 + 7*1 + 4*1 + 1*1 = 22.0
    assert profile["score"] == 22.0
    # Penalty: 25 + 15 + 8 + 2 = 50.0 -> Score = 50.0
    assert profile["security_score"] is None


def test_risk_engine_inconclusive_finding_excluded():
    """Inconclusive findings must not inflate target risk score or decrease security score."""
    findings = [
        {"title": "PUT returned 200", "severity": "HIGH", "status": "INCONCLUSIVE", "finding_type": "INCONCLUSIVE", "category": "HTTP Methods"},
        {"title": "Missing Header", "severity": "LOW", "status": "CONFIRMED", "category": "Headers"},
    ]
    profile = calculate_risk_profile(findings)
    assert profile["total_findings"] == 2
    assert profile["inconclusive_count"] == 1
    assert profile["level"] == "LOW"  # Not HIGH because inconclusive is excluded
    assert profile["score"] == 1.0
    assert profile["security_score"] is None


def test_risk_engine_out_of_scope_finding_excluded():
    """Out of scope platform findings must NOT affect the target application risk score."""
    findings = [
        {"title": "Missing DMARC on appspot.com", "severity": "HIGH", "status": "OUT_OF_SCOPE", "scope": "PLATFORM_DOMAIN", "category": "Security Misconfiguration"},
        {"title": "Cookie Without HttpOnly", "severity": "MEDIUM", "status": "CONFIRMED", "scope": "TARGET_DOMAIN", "category": "Cookie Security"},
    ]
    profile = calculate_risk_profile(findings)
    assert profile["total_findings"] == 2
    assert profile["out_of_scope_count"] == 1
    assert profile["level"] == "MEDIUM"  # Not HIGH because platform DMARC is out of scope
    assert profile["score"] == 4.0
    assert profile["security_score"] is None


def test_risk_engine_duplicate_finding_excluded():
    """Duplicate findings from multiple modules must be merged and only counted once."""
    findings = [
        {"title": "Missing HSTS", "severity": "MEDIUM", "category": "Security Headers", "source_modules": ["headers_cookies"]},
        {"title": "Missing HSTS", "severity": "MEDIUM", "category": "Security Headers", "source_modules": ["vuln_prober"]},
    ]
    profile = calculate_risk_profile(findings)
    assert profile["total_findings"] == 1
    assert profile["score"] == 4.0
    assert profile["security_score"] is None
    assert profile["finding_counts"]["MEDIUM"] == 1


def test_assessment_coverage_high_confidence_and_complete_status():
    """Only a full scan including every core module is complete and scoreable."""
    module_results = [
        {"module_name": name, "status": "SUCCESS", "errors": []}
        for name in CORE_MODULES
    ] + [
        {"module_name": f"Optional{i}", "status": "SUCCESS", "errors": []}
        for i in range(9)
    ]
    profile = calculate_risk_profile(findings=[], module_results=module_results)
    assert profile["assessment_coverage"] == 100.0
    assert profile["assessment_confidence"] == "HIGH"
    assert profile["assessment_status"] == "COMPLETE"
    assert profile["security_score"] == 100.0
    assert profile["assessment_warning"] is None

    # One optional module failing leaves the scan PARTIAL despite high coverage.
    module_results[-1] = {"module_name": "Optional8", "status": "FAILED", "errors": ["err"]}
    profile = calculate_risk_profile(findings=[], module_results=module_results)
    assert profile["assessment_coverage"] == 95.0
    assert profile["assessment_confidence"] == "HIGH"
    assert profile["assessment_status"] == "PARTIAL"
    assert profile["security_score"] is None


def test_assessment_coverage_medium_confidence_and_partial_status():
    """70% to 89% coverage yields MEDIUM confidence and PARTIAL status, no warning."""
    module_results = [
        {"module_name": name, "status": "SUCCESS", "errors": []}
        for name in CORE_MODULES
    ] + [
        {"module_name": f"Optional{i}", "status": "SUCCESS", "errors": []}
        for i in range(9)
    ]
    for i in range(5, 9):
        module_results[len(CORE_MODULES) + i] = {
            "module_name": f"Optional{i}", "status": "FAILED", "errors": ["err"]
        }
    profile = calculate_risk_profile(findings=[], module_results=module_results)
    assert profile["assessment_coverage"] == 80.0
    assert profile["assessment_confidence"] == "MEDIUM"
    assert profile["assessment_status"] == "PARTIAL"
    assert profile["security_score"] is None

    # 7 out of 10 successful -> 70%
    module_results[len(CORE_MODULES) + 4] = {"module_name": "Optional4", "status": "FAILED", "errors": ["err"]}
    module_results[len(CORE_MODULES) + 3] = {"module_name": "Optional3", "status": "FAILED", "errors": ["err"]}
    profile = calculate_risk_profile(findings=[], module_results=module_results)
    assert profile["assessment_coverage"] == 70.0
    assert profile["assessment_confidence"] == "MEDIUM"
    assert profile["assessment_status"] == "PARTIAL"
    assert profile["assessment_warning"] is not None
    assert profile["security_score"] is None


def test_assessment_coverage_low_confidence_and_partial_warning():
    """Below 70% coverage yields LOW confidence, PARTIAL status, and mandatory warning."""
    module_results = [
        {"module_name": name, "status": "SUCCESS", "errors": []}
        for name in CORE_MODULES
    ] + [
        {"module_name": f"Optional{i}", "status": "SUCCESS", "errors": []}
        for i in range(9)
    ]
    # 11 out of 20 successful -> 55%
    for i in range(9):
        module_results[len(CORE_MODULES) + i] = {
            "module_name": f"Optional{i}", "status": "FAILED", "errors": ["err"]
        }
    profile = calculate_risk_profile(findings=[], module_results=module_results)
    assert profile["assessment_coverage"] == 55.0
    assert profile["assessment_confidence"] == "LOW"
    assert profile["assessment_status"] == "PARTIAL"
    assert profile["assessment_warning"] is not None
    assert profile["security_score"] is None


def test_low_coverage_has_no_numeric_security_score():
    module_results = [
        {"module_name": "Module A", "status": "SUCCESS", "errors": []},
        {"module_name": "Module B", "status": "NOT_RUN", "errors": ["time limit"]},
        {"module_name": "Module C", "status": "NOT_RUN", "errors": ["time limit"]},
    ]
    profile = calculate_risk_profile([], module_results=module_results)
    assert profile["assessment_coverage"] < 60
    assert profile["assessment_status"] == "PARTIAL"
    assert profile["security_score"] is None


def test_not_applicable_modules_count_toward_coverage():
    module_results = [
        {"module_name": "Headers", "status": "SUCCESS", "errors": []},
        {"module_name": "No API endpoints", "status": "NOT APPLICABLE", "errors": []},
        {"module_name": "Slow module", "status": "TIMED OUT", "errors": ["timeout"]},
        {"module_name": "Unstarted module", "status": "NOT RUN", "errors": ["time limit reached"]},
    ]
    profile = calculate_risk_profile([], module_results=module_results)
    assert profile["assessment_coverage"] == 50.0
    assert profile["security_score"] is None
