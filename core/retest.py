"""Fingerprint-based retest comparison with coverage-aware fixed status."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List

from modules.target_validator import normalize_target


def compare_retest_assessments(
    before: Dict[str, Any],
    after: Dict[str, Any],
    before_findings: Iterable[Dict[str, Any]],
    after_findings: Iterable[Dict[str, Any]],
    after_modules: Iterable[Dict[str, Any]],
) -> Dict[str, Any]:
    """Compare completed assessments of the same normalized target."""
    before_target = normalize_target(str(before.get("normalized_url") or before.get("target") or ""))
    after_target = normalize_target(str(after.get("normalized_url") or after.get("target") or ""))
    if not before_target or before_target != after_target:
        raise ValueError("Retest assessments must have the same normalized target.")
    if str(before.get("status", "")).upper() != "COMPLETED":
        raise ValueError("The baseline assessment must be completed.")
    if str(after.get("status", "")).upper() != "COMPLETED":
        raise ValueError("The retest assessment must be completed.")

    before_by_fingerprint = {
        str(finding.get("fingerprint")): finding
        for finding in before_findings
        if finding.get("fingerprint")
    }
    after_by_fingerprint = {
        str(finding.get("fingerprint")): finding
        for finding in after_findings
        if finding.get("fingerprint")
    }
    module_statuses = {
        str(module.get("module_name", "")): str(module.get("status", "")).upper().replace("_", " ")
        for module in after_modules
    }

    items: List[Dict[str, Any]] = []
    for fingerprint, finding in before_by_fingerprint.items():
        if fingerprint in after_by_fingerprint:
            items.append({
                **after_by_fingerprint[fingerprint],
                "retest_status": "Still open",
                "previous_finding": finding,
            })
            continue

        source_modules = finding.get("source_modules") or []
        if isinstance(source_modules, str):
            source_modules = [source_modules]
        if source_modules:
            unverified = [
                name for name in source_modules
                if module_statuses.get(str(name)) != "SUCCESS"
            ]
            if unverified:
                raise ValueError(
                    "Cannot mark findings Fixed because their source modules did not succeed in the retest: "
                    + ", ".join(sorted(set(map(str, unverified))))
                )
        elif str(after.get("assessment_status", "")).upper() != "COMPLETE":
            raise ValueError(
                "Cannot mark a finding Fixed without source-module metadata unless the retest is COMPLETE."
            )
        items.append({
            **finding,
            "retest_status": "Fixed",
            "previous_finding": finding,
        })

    for fingerprint, finding in after_by_fingerprint.items():
        if fingerprint not in before_by_fingerprint:
            items.append({**finding, "retest_status": "New"})

    status_order = {"Still open": 0, "New": 1, "Fixed": 2}
    items.sort(key=lambda item: (
        status_order.get(str(item.get("retest_status")), 3),
        str(item.get("severity", "INFO")),
        str(item.get("title", "")),
    ))
    counts = {
        status: sum(1 for item in items if item["retest_status"] == status)
        for status in ("Fixed", "Still open", "New")
    }
    return {
        "target": before_target,
        "before_assessment_id": before.get("id"),
        "after_assessment_id": after.get("id"),
        "counts": counts,
        "items": items,
    }
