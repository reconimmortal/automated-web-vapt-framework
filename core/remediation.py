"""Reusable first-pass remediation guidance keyed by finding classification."""

from __future__ import annotations

from typing import Dict, List

from core.models import FindingType


REMEDIATION_LIBRARY: Dict[str, Dict[str, object]] = {
    FindingType.VULNERABILITY.value: {
        "explanation": "A weakness with evidence was observed; the precise cause and impact still require application-specific validation.",
        "steps": [
            "Reproduce the behavior safely in a non-production environment.",
            "Fix the underlying code or configuration using the relevant secure-development guidance.",
            "Add a regression test that covers the corrected behavior.",
            "Retest the affected endpoint and review adjacent functionality.",
        ],
        "example": "Use parameterized database queries, context-aware output encoding, and server-side authorization checks as applicable.",
        "verification": "Retest the original URL with a benign request and confirm the unsafe behavior is absent; run the associated regression test.",
        "references": ["SQL Injection Prevention Cheat Sheet", "Cross Site Scripting Prevention Cheat Sheet", "Authorization Cheat Sheet"],
    },
    FindingType.MISCONFIGURATION.value: {
        "explanation": "A security-relevant setting may be absent or weaker than intended.",
        "steps": [
            "Confirm the observed setting against the approved deployment baseline.",
            "Apply the setting at the application, web-server, or reverse-proxy layer.",
            "Deploy through the normal change process and review compatibility.",
        ],
        "example": "For nginx, set security response headers in the applicable server or location block; for Apache, use Header directives in the virtual host.",
        "verification": "Repeat the read-only request and confirm the expected response header or method policy is present.",
        "references": ["HTTP Headers Cheat Sheet", "Secure Configuration Cheat Sheet"],
    },
    FindingType.SECURITY_CONTROL_GAP.value: {
        "explanation": "A defensive control was not observed by this limited automated check; absence is not proof that no control exists.",
        "steps": [
            "Confirm the control in the actual deployment and provider configuration.",
            "Implement or tune the control according to the approved architecture.",
            "Document exceptions and assign an owner for periodic review.",
        ],
        "example": "Configure the relevant control in the web server or cloud provider and keep its policy under version control.",
        "verification": "Review the effective deployed policy and its logs; do not rely on a single response header as proof.",
        "references": ["Secure Configuration Cheat Sheet", "Logging Cheat Sheet"],
    },
    FindingType.OBSERVATION.value: {
        "explanation": "An informational condition was observed; it is not necessarily a vulnerability.",
        "steps": [
            "Validate the observation with the service owner.",
            "Decide whether the information or behavior is expected for this asset.",
            "Reduce unnecessary exposure where it provides no operational value.",
        ],
        "example": "Remove unnecessary server-version banners from the edge configuration when operationally feasible.",
        "verification": "Repeat the passive check and confirm the exposure is reduced without affecting service behavior.",
        "references": ["Secure Configuration Cheat Sheet"],
    },
    FindingType.INFORMATIONAL.value: {
        "explanation": "The result provides context but does not establish a security weakness.",
        "steps": [
            "Review the observation and its stated limitations.",
            "Record the decision and any accepted risk.",
            "Request manual review if the observation affects a sensitive workflow.",
        ],
        "example": "No code change is warranted unless manual review confirms a weakness.",
        "verification": "Confirm the observation remains understood and correctly scoped.",
        "references": ["Logging Cheat Sheet"],
    },
    FindingType.INCONCLUSIVE.value: {
        "explanation": "The automated check did not collect enough evidence to confirm or rule out the condition.",
        "steps": [
            "Do not report the condition as confirmed.",
            "Repeat the check only within approved scope and with a safe test account or lab.",
            "Use manual review to determine whether additional evidence is justified.",
        ],
        "example": "Treat a status code alone as insufficient proof of a state change or access-control flaw.",
        "verification": "Document the additional evidence needed and close the item only after a manual or safe retest.",
        "references": ["Authorization Cheat Sheet", "Logging Cheat Sheet"],
    },
}


def get_remediation_entry(finding_type: str) -> Dict[str, object]:
    """Return remediation guidance for a finding classification."""
    return dict(REMEDIATION_LIBRARY.get(
        str(finding_type).upper(),
        REMEDIATION_LIBRARY[FindingType.INFORMATIONAL.value],
    ))


def remediation_types() -> List[str]:
    """Return the finding types that require remediation-library entries."""
    return [finding_type.value for finding_type in FindingType]
