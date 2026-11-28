"""Generate a bug-bounty finding template for confirmed observations only."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from config import config
from core.redaction import redact_sensitive_data


def _safe_markdown(value: Any) -> str:
    text = redact_sensitive_data(value or "")
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").strip()


def render_bug_bounty_markdown(
    assessment: Dict[str, Any],
    findings: List[Dict[str, Any]],
) -> str:
    """Render only findings whose confidence label is exactly Confirmed."""
    confirmed = [finding for finding in findings if finding.get("confidence_level") == "Confirmed"]
    if not confirmed:
        return "# Bug Bounty Findings\n\nNo findings with Confirmed confidence are available for this assessment.\n"

    sections = ["# Bug Bounty Findings"]
    for finding in confirmed:
        asset = finding.get("url_checked") or finding.get("target") or assessment.get("normalized_url") or assessment.get("target", "")
        sections.extend([
            "",
            f"## {_safe_markdown(finding.get('title', 'Finding'))}",
            "",
            f"**Asset:** {_safe_markdown(asset)}",
            "",
            "### Summary",
            _safe_markdown(finding.get("description", "")),
            "",
            "### Evidence",
            _safe_markdown(finding.get("evidence", "")),
            "",
            "### Impact",
            _safe_markdown(finding.get("impact", "")),
            "",
            "### Remediation",
            _safe_markdown(finding.get("recommendation", "")),
        ])
    return "\n".join(sections).rstrip() + "\n"


def export_bug_bounty_markdown(
    assessment: Dict[str, Any],
    findings: List[Dict[str, Any]],
    output_path: Optional[Path] = None,
) -> str:
    """Write the confirmed-finding template and return its absolute path."""
    export_dir = config.BASE_DIR / "exports" / "bug-bounty"
    export_dir.mkdir(parents=True, exist_ok=True)
    scan_id = str(assessment.get("id", "unknown"))[:8]
    destination = output_path or export_dir / f"findings_{scan_id}.md"
    destination.write_text(render_bug_bounty_markdown(assessment, findings), encoding="utf-8")
    return str(destination)
