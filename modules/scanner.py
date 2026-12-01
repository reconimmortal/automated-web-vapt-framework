"""Assessment Pipeline Orchestrator and Scanner Engine for Web VAPT Framework.

Coordinates multi-stage vulnerability scans, executes security modules with fault isolation,
correlates CVE intelligence, maps external attack surface, persists records, and generates
executive PDF, JSON, CSV, and SARIF export reports.
"""

from __future__ import annotations

import socket
import threading
import getpass
import time
import traceback
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

from config import config
from core.deduplication import deduplicate_findings
from core.engagement import request_scope
from core.logging_config import get_logger
from core.models import ModuleResult, TargetInfo
from core.normalizer import normalize_and_validate_finding
from core.risk_engine import calculate_risk_profile
from core.scan_plan import CORE_MODULES, MODULE_ORDER, MODULE_TIMEOUT_SECONDS
from core.validators import normalize_target, validate_target
from exports.csv_exporter import export_assessment_csv
from exports.json_exporter import export_assessment_json
from exports.sarif_exporter import export_assessment_sarif
from modules.common import create_module_result, create_safe_session, diagnose_request_exception, safe_request
from modules.api_auditor import run_api_security_audit
from modules.attack_surface import build_attack_surface
from modules.cms_auditor import run_cms_audit
from modules.content_discovery import run_content_discovery
from modules.cve_lookup import correlate_technologies_with_cves
from modules.database_manager import db_manager
from modules.email_security import run_email_security_audit
from modules.headers_cookies import run_headers_and_cookies_audit
from modules.http_methods import run_http_methods_audit
from modules.js_analyzer import run_js_analysis
from modules.port_scanner import run_port_scan
from modules.recon import run_reconnaissance
from modules.report_generator import generate_pdf_report
from modules.sri_auditor import run_sri_audit
from modules.ssl_checker import run_ssl_audit
from modules.subdomain_enum import run_subdomain_enumeration
from modules.threat_intel import run_threat_intelligence
from modules.vdp_auditor import run_vdp_audit
from modules.vuln_prober import run_vulnerability_probe
from modules.waf_detector import run_waf_detection

logger = get_logger("scanner")
_SCAN_STOP_EVENTS: Dict[str, threading.Event] = {}
_SCAN_STOP_LOCK = threading.Lock()


class _CombinedStopEvent:
    def __init__(self, *events: threading.Event) -> None:
        self._events = events

    def is_set(self) -> bool:
        return any(event.is_set() for event in self._events)


def request_scan_stop(assessment_id: str) -> bool:
    """Request cancellation of a running assessment."""
    with _SCAN_STOP_LOCK:
        stop_event = _SCAN_STOP_EVENTS.get(assessment_id)
    if not stop_event:
        return False
    stop_event.set()
    return True

CONNECTIVITY_TIMEOUT_MESSAGE = (
    "Target connection timed out after 15 seconds. The target may be unavailable, "
    "blocked by the network, or not accepting HTTP/HTTPS connections."
)

# Per-request read cap applied to every stage module during a web scan. Endpoints that
# are slow to respond (but reachable) must not let a single module consume the entire
# configured assessment budget with one hanging request. Connect remains 5s and the
# absolute read ceiling (15s) is never exceeded — this is simply a tighter default.
SCAN_READ_TIMEOUT_CAP = 8


def check_target_connectivity(
    normalized_url: str,
    opts: Optional[Dict[str, Any]] = None,
    connect_timeout: int = 5,
    read_timeout: int = 15,
) -> Tuple[bool, Optional[str]]:
    """Send a bounded pre-flight probe to confirm the target accepts HTTP/HTTPS connections.

    Every network operation here is wrapped in try/except and carries a hard timeout, so a
    blocking or unreachable target (ConnectTimeout, ReadTimeout, ConnectionError, DNS failure)
    is detected up front instead of leaving the assessment stuck in PENDING or RUNNING.

    The default HTTP timeout is a (connect, read) tuple of (5, 15) seconds as required.
    Returns:
        (ok, diagnostic) - ok=False and a human-readable reason when the target is unreachable.
    """
    options = opts or {}
    connect_timeout = int(options.get("connect_timeout", connect_timeout) or connect_timeout)
    read_timeout = int(options.get("read_timeout", read_timeout) or read_timeout)
    session = create_safe_session(timeout=max(connect_timeout, read_timeout))
    timeout_tuple = (connect_timeout, read_timeout)
    last_error: Optional[str] = None

    try:
        # GET first: it is the definitive proof that the target serves HTTP/S content
        # and is not blocked by HEAD-specific restrictions or bot-protection layers.
        for method in ("GET", "HEAD"):
            try:
                response = safe_request(
                    method,
                    normalized_url,
                    session=session,
                    timeout=timeout_tuple,
                    allow_redirects=False,
                )
                if response is None:
                    last_error = getattr(session, "last_error", None) or f"HTTP {method} probe returned no response."
                    continue
                logger.debug(
                    f"Connectivity probe ({method}) OK for {normalized_url} "
                    f"(status={getattr(response, 'status_code', 'n/a')})"
                )
                return True, None
            except (requests.exceptions.RequestException, socket.timeout, socket.gaierror, OSError) as exc:
                last_error = diagnose_request_exception(exc, normalized_url)
                logger.warning(
                    f"Connectivity probe ({method}) failed for {normalized_url}: {last_error}"
                )
        return False, last_error or f"Target {normalized_url} could not be reached."
    finally:
        try:
            session.close()
        except Exception:
            pass


def _run_with_deadline(
    budget_seconds: float,
    func: Callable[..., Any],
    *args: Any,
    cancellation_event: Optional[threading.Event] = None,
    engagement_profile: Optional[Dict[str, Any]] = None,
    global_stop_event: Optional[threading.Event] = None,
    **kwargs: Any,
) -> Tuple[bool, Any]:
    """Execute a callable in a daemon thread bounded by a hard time budget.

    Even if an individual module ignores its internal timeout and blocks, the
    pipeline stops waiting at ``budget_seconds`` and can continue to later modules.

    Returns:
        (True, result) when the callable finished in time.
        (False, None) when the callable was still running at the deadline.
    Raises:
        Any exception raised by the callable, if it finished with an error.
    """
    box: Dict[str, Any] = {}

    def _target() -> None:
        try:
            events = tuple(
                event for event in (cancellation_event, global_stop_event)
                if event is not None
            )
            request_scope_event = _CombinedStopEvent(*events) if events else None
            with request_scope(engagement_profile, request_scope_event):
                box["value"] = func(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - captured and re-raised in caller thread
            box["exc"] = exc

    thread = threading.Thread(target=_target, name="bounded-scan-stage", daemon=True)
    thread.start()
    thread.join(max(0.1, float(budget_seconds)))

    if thread.is_alive():
        if cancellation_event:
            cancellation_event.set()
        logger.warning(
            "Bounded stage did not finish within %.1fs budget; abandoning wait.",
            float(budget_seconds),
        )
        return False, None
    if "exc" in box:
        raise box["exc"]
    return True, box.get("value")


def _message_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if str(item)]
    return [str(value)]


def _normalize_module_status(status: Any, succeeded: bool, errors: List[str]) -> str:
    raw_status = getattr(status, "value", status)
    normalized = str(raw_status or "").strip().upper().replace("_", " ")
    if normalized in ("NOT APPLICABLE", "N/A"):
        return "NOT APPLICABLE"
    if normalized in ("TIMED OUT", "TIMEOUT", "TIMEDOUT"):
        return "TIMED OUT"
    if normalized == "NOT RUN" or normalized.startswith("NOT RUN "):
        return "NOT RUN"
    if normalized == "SKIPPED":
        return "NOT RUN"
    if normalized in ("ERROR", "FAILED") or errors or not succeeded:
        return "ERROR"
    return "SUCCESS"


def execute_pipeline(
    assessment_id: str,
    target: str,
    options: Optional[Dict[str, Any]] = None,
    progress_callback: Optional[Callable[[str, str], None]] = None,
) -> Dict[str, Any]:
    """Execute the multi-stage security assessment pipeline with full fault isolation and scope governance.

    Args:
        assessment_id: Unique UUID of the assessment
        target: Target URL, hostname, or IP address
        options: Custom scan options (timeouts, port range, scan_profile, auth context, etc.)
        progress_callback: Optional callback receiving (stage_name, message)

    Returns:
        Summary dictionary of the completed assessment.

    The pipeline body runs inside a global guard so that any unexpected exception is
    converted into a persisted FAILED lifecycle transition instead of silently killing
    the background worker thread (which previously left assessments stuck in PENDING).
    A hard deadline (config.MAX_SCAN_DURATION) prevents the scan from hanging forever.
    """
    opts = options or {}
    timeout = opts.get("timeout", config.DEFAULT_TIMEOUT)
    # Tighten slow-site behaviour: a single hanging request must never eat the whole
    # scan budget. This stays well under the 15s read ceiling documented as the cap.
    timeout = min(int(timeout or config.DEFAULT_TIMEOUT), SCAN_READ_TIMEOUT_CAP)
    ports = opts.get("ports", config.DEFAULT_PORT_RANGE)
    profile = str(opts.get("profile", opts.get("scan_profile", "STANDARD"))).upper()
    max_duration = int(opts.get("max_duration", config.MAX_SCAN_DURATION or 900) or 900)

    def notify(stage: str, msg: str):
        logger.info(f"[{assessment_id[:8]}] [{stage}] {msg}")
        if progress_callback:
            try:
                progress_callback(stage, msg)
            except Exception:
                pass

    normalized_url = normalize_target(target)
    deadline = time.monotonic() + max_duration
    global_stop_event = threading.Event()
    with _SCAN_STOP_LOCK:
        _SCAN_STOP_EVENTS[assessment_id] = global_stop_event

    def deadline_exceeded() -> bool:
        return time.monotonic() >= deadline

    try:
        return _assess(
            assessment_id,
            target,
            normalized_url,
            opts,
            timeout,
            ports,
            profile,
            deadline,
            deadline_exceeded,
            notify,
            global_stop_event,
        )
    except Exception as exc:
        logger.error(
            f"Assessment {assessment_id} failed with unhandled pipeline exception",
            exc_info=True,
        )
        error_message = str(exc) or exc.__class__.__name__
        _mark_assessment_failed(assessment_id, error_message)
        notify("FAIL", error_message)
        return {
            "id": assessment_id,
            "target": target,
            "status": "FAILED",
            "error": error_message,
        }
    finally:
        with _SCAN_STOP_LOCK:
            _SCAN_STOP_EVENTS.pop(assessment_id, None)


def _assess(
    assessment_id: str,
    target: str,
    normalized_url: str,
    opts: Dict[str, Any],
    timeout: int,
    ports: str,
    profile: str,
    deadline: float,
    deadline_exceeded: Callable[[], bool],
    notify: Callable[[str, str], None],
    global_stop_event: threading.Event,
) -> Dict[str, Any]:
    """Run the full pipeline body under execute_pipeline's global exception guard."""

    # 1. Authorization & Scope Governance Pre-Check
    from core.authorization import verify_target_authorization
    engagement_profile = opts.get("engagement_profile")
    operator = (
        str(engagement_profile.get("operator"))
        if engagement_profile and engagement_profile.get("operator")
        else str(opts.get("operator") or getpass.getuser() or "UNKNOWN")
    )
    if engagement_profile:
        from core.engagement import validate_engagement_profile

        profile_valid, profile_reason = validate_engagement_profile(engagement_profile, normalized_url)
        if not db_manager.get_assessment(assessment_id):
            db_manager.create_assessment(
                target=target,
                normalized_url=normalized_url,
                options=opts,
                assessment_id=assessment_id,
            )
        db_manager.log_audit_event(
            event_type="ENGAGEMENT_SCOPE_CHECK",
            message=f"Engagement scope check {'passed' if profile_valid else 'failed'} for {normalized_url}",
            level="INFO" if profile_valid else "WARNING",
            actor=str(engagement_profile.get("operator") or "UNKNOWN"),
            assessment_id=assessment_id,
            details={
                "operator": engagement_profile.get("operator"),
                "profile_name": engagement_profile.get("name"),
                "target": normalized_url,
                "scope_check_result": "PASS" if profile_valid else "FAIL",
                "reason": profile_reason,
            },
        )
        if not profile_valid:
            db_manager.update_assessment(
                assessment_id,
                status="FAILED",
                end_time=datetime.now(timezone.utc).isoformat(),
                completed_at=datetime.now(timezone.utc).isoformat(),
                assessment_status="SCOPE_REFUSED",
                current_module="Engagement scope check failed",
                security_score=None,
                assessment_coverage=0.0,
                error_message=profile_reason,
            )
            notify("ABORT", profile_reason)
            return {
                "id": assessment_id,
                "target": target,
                "status": "FAILED",
                "error": profile_reason,
                "assessment_coverage": 0.0,
                "security_score": None,
            }
    has_consent = bool(opts.get("authorized_consent", opts.get("consent", False)))
    is_auth, auth_reason, auth_record = verify_target_authorization(
        normalized_url,
        allow_lab_mode=opts.get("allow_lab_mode"),
        has_user_consent=has_consent,
    )

    if not is_auth:
        logger.warning(f"Scan aborted for target {normalized_url}: {auth_reason}")
        notify("ABORT", f"Authorization check failed: {auth_reason}")
        if not db_manager.get_assessment(assessment_id):
            db_manager.create_assessment(
                target=target,
                normalized_url=normalized_url,
                options=opts,
                assessment_id=assessment_id,
            )
        db_manager.update_assessment(
            assessment_id,
            status="FAILED",
            end_time=datetime.now(timezone.utc).isoformat(),
            completed_at=datetime.now(timezone.utc).isoformat(),
            assessment_status="UNAUTHORIZED",
            current_module="Authorization check failed",
            security_score=0.0,
            assessment_coverage=0.0,
            error_message=auth_reason,
        )
        db_manager.log_audit_event(
            event_type="ASSESSMENT_ABORTED_UNAUTHORIZED",
            message=f"Assessment blocked for {normalized_url}: {auth_reason}",
            level="WARNING",
            actor=operator,
            assessment_id=assessment_id,
            details={
                "target": normalized_url,
                "operator": operator,
                "scope_check_result": "FAIL",
                "reason": auth_reason,
            },
        )
        return {
            "id": assessment_id,
            "target": target,
            "status": "FAILED",
            "error": auth_reason,
            "security_score": 0.0,
            "assessment_coverage": 0.0,
        }

    # Ensure assessment record exists in database
    if not db_manager.get_assessment(assessment_id):
        db_manager.create_assessment(
            target=target,
            normalized_url=normalized_url,
            options=opts,
            assessment_id=assessment_id,
        )

    # Mark assessment as RUNNING
    auth_id = auth_record.get("authorization_id") if auth_record else None
    db_manager.update_assessment(
        assessment_id,
        status="RUNNING",
        authorization_id=auth_id,
        scan_profile=profile,
        current_module="Starting scan",
        assessment_coverage=0.0,
        error_message=None,
        completed_at=None,
    )
    notify("START", f"Scan started for assessment {assessment_id}")
    db_manager.log_audit_event(
        event_type="ASSESSMENT_STARTED",
        message=f"Started {profile} assessment for {normalized_url}",
        actor=operator,
        assessment_id=assessment_id,
        details={
            "profile": profile,
            "target": normalized_url,
            "operator": operator,
            "scope_check_result": "PASS",
            "authorization_reference": engagement_profile.get("authorization_reference") if engagement_profile else auth_id,
        },
    )

    # Pre-flight target connectivity check: an unreachable target must produce a clean,
    # persisted FAILED state (with readable error, completed_at, and no stuck worker).
    if opts.get("preflight", True):
        # Keep the probe cheap: HEAD is often unsupported or slow, GET to / is the real
        # proof of HTTP service, and a slow-but-reachable site must not burn the budget.
        probe_opts = {
            **opts,
            "connect_timeout": int(opts.get("connect_timeout", 5) or 5),
            "read_timeout": min(int(opts.get("timeout", config.DEFAULT_TIMEOUT) or config.DEFAULT_TIMEOUT), SCAN_READ_TIMEOUT_CAP),
        }
        preflight_budget = max(3.0, min(12.0, deadline - time.monotonic()))
        done, conn_probe = _run_with_deadline(
            preflight_budget,
            check_target_connectivity,
            normalized_url,
            probe_opts,
            engagement_profile=engagement_profile,
            global_stop_event=global_stop_event,
        )
        if not done:
            timeout_msg = (
                f"Target {normalized_url} did not respond within the connectivity "
                f"deadline ({preflight_budget:.0f}s). The target may be unavailable, "
                "blocked by the network, or not accepting HTTP/HTTPS connections."
            )
            logger.error(f"Pre-flight connectivity check timed out for {normalized_url}")
            notify("ABORT", timeout_msg)
            db_manager.update_assessment(
                assessment_id,
                status="FAILED",
                assessment_status="CONNECTIVITY_FAILURE",
                current_module="Connectivity check",
                assessment_coverage=0.0,
                security_score=0.0,
                risk_level=None,
                error_message=timeout_msg,
                completed_at=datetime.now(timezone.utc).isoformat(),
                end_time=datetime.now(timezone.utc).isoformat(),
            )
            db_manager.log_audit_event(
                event_type="ASSESSMENT_FAILED_CONNECTIVITY",
                message=f"Target timed out during pre-flight for {normalized_url}",
                level="ERROR",
                assessment_id=assessment_id,
                details={"target": target, "reason": timeout_msg},
            )
            return {
                "id": assessment_id,
                "target": target,
                "status": "FAILED",
                "error": timeout_msg,
                "error_message": timeout_msg,
                "security_score": 0.0,
                "assessment_coverage": 0.0,
                "risk_level": None,
            }

        ok, conn_diag = conn_probe
        if not ok:
            logger.error(
                f"Pre-flight connectivity check failed for {normalized_url}: {conn_diag}",
                exc_info=True,
            )
            notify("ABORT", CONNECTIVITY_TIMEOUT_MESSAGE)
            db_manager.update_assessment(
                assessment_id,
                status="FAILED",
                assessment_status="CONNECTIVITY_FAILURE",
                current_module="Connectivity check",
                assessment_coverage=0.0,
                security_score=0.0,
                risk_level=None,
                error_message=CONNECTIVITY_TIMEOUT_MESSAGE,
                completed_at=datetime.now(timezone.utc).isoformat(),
                end_time=datetime.now(timezone.utc).isoformat(),
            )
            db_manager.log_audit_event(
                event_type="ASSESSMENT_FAILED_CONNECTIVITY",
                message=f"Target unreachable for {normalized_url}: {conn_diag}",
                level="ERROR",
                assessment_id=assessment_id,
                details={"target": target, "reason": conn_diag},
            )
            return {
                "id": assessment_id,
                "target": target,
                "status": "FAILED",
                "error": CONNECTIVITY_TIMEOUT_MESSAGE,
                "error_message": CONNECTIVITY_TIMEOUT_MESSAGE,
                "security_score": 0.0,
                "assessment_coverage": 0.0,
                "risk_level": None,
            }

    all_findings: List[Dict[str, Any]] = []
    module_records: List[Dict[str, Any]] = []
    detected_technologies: List[Dict[str, Any]] = []

    def run_cve_correlation(module_timeout: float) -> Dict[str, Any]:
        cves, cve_findings = correlate_technologies_with_cves(detected_technologies)
        return create_module_result(
            module_name="CVE Correlation & Intelligence",
            target=normalized_url,
            success=True,
            status="SUCCESS",
            data={"matches": cves},
            findings=cve_findings,
        )

    # Core, read-only checks run before optional discovery and intelligence modules.
    all_stages = [
        (
            "Security Headers & Cookies",
            lambda stage_timeout: run_headers_and_cookies_audit(normalized_url, timeout=stage_timeout),
            ["QUICK", "STANDARD", "DEEP", "API", "AUTHENTICATED", "MONITORING"],
        ),
        (
            "SSL/TLS Configuration",
            lambda stage_timeout: run_ssl_audit(normalized_url, timeout=stage_timeout),
            ["QUICK", "STANDARD", "DEEP", "API", "AUTHENTICATED", "MONITORING"],
        ),
        (
            "HTTP Method Security",
            lambda stage_timeout: run_http_methods_audit(normalized_url, timeout=stage_timeout),
            ["QUICK", "STANDARD", "DEEP", "API", "AUTHENTICATED"],
        ),
        (
            "Email Security & Anti-Spoofing",
            lambda stage_timeout: run_email_security_audit(normalized_url, timeout=stage_timeout),
            ["STANDARD", "DEEP"],
        ),
        (
            "RFC 9116 & Security Policy Audit",
            lambda stage_timeout: run_vdp_audit(normalized_url, timeout=stage_timeout),
            ["STANDARD", "DEEP"],
        ),
        (
            "Subresource Integrity (SRI) Audit",
            lambda stage_timeout: run_sri_audit(normalized_url, timeout=stage_timeout),
            ["STANDARD", "DEEP", "AUTHENTICATED"],
        ),
        (
            "Client-Side JavaScript Analysis",
            lambda stage_timeout: run_js_analysis(normalized_url, timeout=stage_timeout),
            ["STANDARD", "DEEP", "AUTHENTICATED"],
        ),
        (
            "Content & Directory Discovery",
            lambda stage_timeout: run_content_discovery(normalized_url, timeout=stage_timeout),
            ["STANDARD", "DEEP"],
        ),
        (
            "API & GraphQL Security",
            lambda stage_timeout: run_api_security_audit(normalized_url, timeout=stage_timeout),
            ["QUICK", "STANDARD", "DEEP", "API", "AUTHENTICATED"],
        ),
        (
            "CMS & Framework Security",
            lambda stage_timeout: run_cms_audit(normalized_url, timeout=stage_timeout),
            ["STANDARD", "DEEP"],
        ),
        (
            "Safe Vulnerability Probing",
            lambda stage_timeout: run_vulnerability_probe(normalized_url, timeout=stage_timeout),
            ["QUICK", "STANDARD", "DEEP", "API", "AUTHENTICATED"],
        ),
        (
            "WAF & Perimeter Defense",
            lambda stage_timeout: run_waf_detection(normalized_url, timeout=stage_timeout),
            ["QUICK", "STANDARD", "DEEP", "API", "AUTHENTICATED", "MONITORING"],
        ),
        (
            "Port & Service Discovery",
            lambda stage_timeout: run_port_scan(normalized_url, port_range=ports, timeout=stage_timeout),
            ["STANDARD", "DEEP"],
        ),
        (
            "Reconnaissance & OSINT",
            lambda stage_timeout: run_reconnaissance(normalized_url, timeout=stage_timeout),
            ["QUICK", "STANDARD", "DEEP", "API", "AUTHENTICATED", "MONITORING"],
        ),
        (
            "Subdomain Enumeration",
            lambda stage_timeout: run_subdomain_enumeration(
                normalized_url,
                timeout=stage_timeout,
                scope_profile=opts.get("engagement_profile"),
            ),
            ["STANDARD", "DEEP"],
        ),
        (
            "Threat Intelligence & Reputation",
            lambda stage_timeout: run_threat_intelligence(normalized_url, timeout=stage_timeout),
            ["STANDARD", "DEEP", "MONITORING"],
        ),
        (
            "CVE Correlation & Intelligence",
            run_cve_correlation,
            ["STANDARD", "DEEP"],
        ),
    ]

    # Filter applicable stages based on active scan profile.
    # Port sweeping is opt-in and stays disabled by default (safe, non-destructive by design).
    stages = []
    profile_excluded_stages = []
    port_scan_enabled = bool(opts.get("port_scan", config.PORT_SCAN_ENABLED))
    for name, func, applicable_profiles in all_stages:
        if name == "Port & Service Discovery" and not port_scan_enabled:
            module_records.append({
                "module_name": name,
                "status": "NOT APPLICABLE",
                "duration_seconds": 0.0,
                "data": {"reason": "port_scan_disabled"},
                "errors": [],
                "warnings": ["Port scanning is opt-in and was disabled."],
            })
            db_manager.save_module_result(
                assessment_id=assessment_id,
                module_name=name,
                status="NOT APPLICABLE",
                duration_seconds=0.0,
                data={"reason": "port_scan_disabled"},
                warnings=["Port scanning is opt-in and was disabled."],
            )
            continue
        if name == "Subdomain Enumeration":
            engagement_profile = opts.get("engagement_profile")
            scoped_domains = engagement_profile.get("in_scope_domains", []) if isinstance(engagement_profile, dict) else []
            if isinstance(scoped_domains, str):
                scoped_domains = scoped_domains.replace(",", "\n").splitlines()
            has_wildcard_scope = any(
                str(domain).strip().startswith("*.")
                for domain in scoped_domains
            )
            if not has_wildcard_scope:
                scope_reason = "Subdomain enumeration not run: an explicit wildcard subdomain scope is required."
                module_records.append({
                    "module_name": name,
                    "status": "NOT APPLICABLE",
                    "duration_seconds": 0.0,
                    "data": {"reason": "wildcard_scope_required"},
                    "errors": [],
                    "warnings": [scope_reason],
                })
                db_manager.save_module_result(
                    assessment_id=assessment_id,
                    module_name=name,
                    status="NOT APPLICABLE",
                    duration_seconds=0.0,
                    data={"reason": "wildcard_scope_required"},
                    warnings=[scope_reason],
                )
                notify("SCOPE", scope_reason)
                continue
        if profile in applicable_profiles or profile == "STANDARD":
            stages.append((name, func))
        else:
            profile_excluded_stages.append(name)

    total_stages = len(stages)
    planned_stage_count = len(all_stages)
    max_duration = int(opts.get("max_duration", config.MAX_SCAN_DURATION or 900) or 900)
    executed_stages: set = set()
    completed_stages = sum(
        1 for module in module_records
        if str(module.get("status", "")).upper().replace("_", " ") in ("SUCCESS", "NOT APPLICABLE")
    )
    time_limit_reason: Optional[str] = None
    for idx, (stage_name, stage_func) in enumerate(stages, 1):
        if global_stop_event.is_set():
            time_limit_reason = "NOT RUN (scan stopped): the operator requested cancellation."
            break
        if deadline_exceeded():
            time_limit_reason = (
                f"NOT RUN (time limit reached): the overall {max_duration}s scan limit was reached before this module started."
            )
            break

        running_coverage = round((completed_stages / max(1, planned_stage_count)) * 100.0, 1)
        db_manager.update_assessment(
            assessment_id,
            status="RUNNING",
            assessment_coverage=running_coverage,
            assessment_status=f"STAGE_{idx}_OF_{total_stages}",
            current_module=stage_name,
            error_message=None,
        )
        notify(stage_name, f"Executing security audit stage [{idx}/{total_stages}]: {stage_name}...")
        module_cap = float(MODULE_TIMEOUT_SECONDS.get(stage_name, SCAN_READ_TIMEOUT_CAP))
        module_timeout = max(0.1, min(float(timeout), module_cap))
        remaining_time = deadline - time.monotonic()
        if remaining_time <= 0:
            time_limit_reason = (
                f"NOT RUN (time limit reached): the overall {max_duration}s scan limit was reached before this module started."
            )
            break
        stage_budget = min(module_timeout, remaining_time)
        module_cancel = threading.Event()
        module_started = time.monotonic()
        try:
            done, mod_result = _run_with_deadline(
                stage_budget,
                stage_func,
                module_timeout,
                cancellation_event=module_cancel,
                engagement_profile=engagement_profile,
                global_stop_event=global_stop_event,
            )
            module_duration = time.monotonic() - module_started
            if not done:
                overall_limit_hit = deadline_exceeded()
                timeout_msg = (
                    f"Module '{stage_name}' timed out after its {stage_budget:.2f}s execution budget."
                    if not overall_limit_hit
                    else f"Module '{stage_name}' timed out when the overall {max_duration}s scan limit was reached."
                )
                logger.error(
                    f"SCAN MODULE TIMED OUT: {stage_name} in assessment {assessment_id}",
                )
                db_manager.save_module_result(
                    assessment_id=assessment_id,
                    module_name=stage_name,
                    status="TIMED OUT",
                    duration_seconds=module_duration,
                    data={},
                    errors=[timeout_msg],
                )
                module_records.append({
                    "module_name": stage_name,
                    "status": "TIMED OUT",
                    "duration_seconds": module_duration,
                    "data": {},
                    "errors": [timeout_msg],
                    "warnings": [],
                })
                executed_stages.add(stage_name)
                notify(stage_name, timeout_msg)
                if overall_limit_hit:
                    time_limit_reason = (
                        f"NOT RUN (time limit reached): the overall {max_duration}s scan limit was reached while "
                        f"running '{stage_name}'."
                    )
                    break
                post_coverage = round((completed_stages / max(1, planned_stage_count)) * 100.0, 1)
                db_manager.update_assessment(
                    assessment_id,
                    status="RUNNING",
                    assessment_coverage=post_coverage,
                    current_module=stage_name,
                )
                continue

            if not isinstance(mod_result, dict):
                mod_result = {
                    "success": False,
                    "data": {},
                    "findings": [],
                    "errors": [f"Module returned an invalid result: {type(mod_result).__name__}"],
                    "warnings": [],
                    "execution_time_seconds": 0.0,
                }
            errors = _message_list(mod_result.get("errors"))
            warnings = _message_list(mod_result.get("warnings"))
            data = mod_result.get("data")
            if not isinstance(data, dict):
                data = {}
            status = _normalize_module_status(
                mod_result.get("status"),
                bool(mod_result.get("success")),
                errors,
            )
            if status == "NOT APPLICABLE" and not errors and not warnings:
                reason = data.get("reason") or "Module determined that this check does not apply to the target."
                warnings = [str(reason)]
            if status == "NOT RUN" and not errors and not warnings:
                errors = ["Module reported NOT RUN without a reason."]
            if status == "ERROR" and not errors:
                errors = ["Module reported failure without an error message."]

            duration = module_duration
            raw_findings = mod_result.get("findings", [])

            # Extract detected technologies for CVE correlation
            if "technologies" in data and isinstance(data["technologies"], list):
                for t in data["technologies"]:
                    if isinstance(t, dict):
                        detected_technologies.append(t)
                    elif isinstance(t, str):
                        detected_technologies.append({"name": t, "category": "General"})

            # Central finding normalization and evidence validation
            validated_stage_findings = []
            for f in raw_findings:
                norm_f = normalize_and_validate_finding(
                    f, source_module=stage_name, target_host=normalized_url
                )
                validated_stage_findings.append(norm_f)
                all_findings.append(norm_f)

            module_records.append({
                "module_name": stage_name,
                "status": status,
                "duration_seconds": duration,
                "data": data,
                "errors": errors,
                "warnings": warnings,
            })

            # Persist module execution trace in database
            db_manager.save_module_result(
                assessment_id=assessment_id,
                module_name=stage_name,
                status=status,
                duration_seconds=duration,
                data=data,
                errors=errors,
                warnings=warnings,
            )
            executed_stages.add(stage_name)
            if status in ("SUCCESS", "NOT APPLICABLE"):
                completed_stages += 1
            notify(stage_name, f"Stage completed in {duration:.2f}s ({len(validated_stage_findings)} findings)")

        except Exception as e:
            module_duration = time.monotonic() - module_started
            logger.error(f"Module {stage_name} failed with unhandled error: {e}", exc_info=True)
            db_manager.save_module_result(
                assessment_id=assessment_id,
                module_name=stage_name,
                status="ERROR",
                duration_seconds=module_duration,
                data={},
                errors=[str(e)],
            )
            module_records.append({
                "module_name": stage_name,
                "status": "ERROR",
                "duration_seconds": module_duration,
                "data": {},
                "errors": [str(e)],
            })
            executed_stages.add(stage_name)
            notify(stage_name, f"Stage failed: {e}")

        post_coverage = round((completed_stages / max(1, planned_stage_count)) * 100.0, 1)
        db_manager.update_assessment(
            assessment_id,
            status="RUNNING",
            assessment_coverage=post_coverage,
            current_module="Finalizing results" if idx == total_stages else stages[idx - 1][0],
        )
        notify("PROGRESS", f"Stage {idx}/{total_stages} persisted. Running coverage: {post_coverage}%")
    # Preserve a row for each planned module that did not start before the global limit.
    if time_limit_reason:
        not_run_status = "NOT RUN"
        reason_code = "overall_time_limit" if "time limit" in time_limit_reason.lower() else "operator_stop"
        for skipped_name, _skipped_func in stages:
            if skipped_name in executed_stages:
                continue
            db_manager.save_module_result(
                assessment_id=assessment_id,
                module_name=skipped_name,
                status=not_run_status,
                duration_seconds=0.0,
                data={"reason": reason_code},
                errors=[time_limit_reason],
            )
            module_records.append({
                "module_name": skipped_name,
                "status": not_run_status,
                "duration_seconds": 0.0,
                "data": {"reason": reason_code},
                "errors": [time_limit_reason],
            })
        notify("SCOPE", time_limit_reason)

    for excluded_name in profile_excluded_stages:
        profile_reason = f"NOT RUN: excluded by the selected {profile} scan profile."
        module_records.append({
            "module_name": excluded_name,
            "status": "NOT RUN",
            "duration_seconds": 0.0,
            "data": {"reason": "profile_excluded"},
            "errors": [profile_reason],
            "warnings": [],
        })
        db_manager.save_module_result(
            assessment_id=assessment_id,
            module_name=excluded_name,
            status="NOT RUN",
            duration_seconds=0.0,
            data={"reason": "profile_excluded"},
            errors=[profile_reason],
        )

    module_order = {name: index for index, name in enumerate(MODULE_ORDER)}
    module_records.sort(key=lambda module: module_order.get(str(module.get("module_name", "")), len(module_order)))

    # Stage: Attack Surface Mapping
    notify("ATTACK_SURFACE", "Synthesizing external attack surface topology...")
    db_manager.update_assessment(
        assessment_id,
        status="RUNNING",
        current_module="Attack surface mapping",
    )
    attack_surface_data = build_attack_surface(normalized_url, module_records, all_findings)
    db_manager.save_attack_surface(assessment_id, attack_surface_data)


    # Risk Engine Calculation & Deduplication
    notify("RISK_ENGINE", "Calculating risk posture score, coverage, and aggregating findings...")
    db_manager.update_assessment(
        assessment_id,
        status="RUNNING",
        current_module="Risk calculation",
    )
    all_findings = db_manager.apply_finding_reviews(all_findings, target=normalized_url)
    risk_profile = calculate_risk_profile(all_findings, module_results=module_records)
    deduped_findings = risk_profile["deduplicated_findings"]

    # Persist deduplicated findings batch in database
    db_manager.save_findings_batch(assessment_id, deduped_findings)

    # Fetch updated assessment record
    assessment_record = db_manager.get_assessment(assessment_id) or {}
    assessment_record.update({
        "status": "COMPLETED",
        "end_time": datetime.now(timezone.utc).isoformat(),
        "risk_level": risk_profile["risk_level"],
        "risk_score": risk_profile["risk_score"],
        "security_score": risk_profile["security_score"],
        "assessment_coverage": risk_profile["assessment_coverage"],
        "assessment_status": risk_profile["assessment_status"],
        "assessment_confidence": risk_profile.get("assessment_confidence", "HIGH"),
        "assessment_warning": risk_profile.get("assessment_warning"),
        "total_findings": risk_profile["total_findings"],
        "critical_count": risk_profile["critical_count"],
        "high_count": risk_profile["high_count"],
        "medium_count": risk_profile["medium_count"],
        "low_count": risk_profile["low_count"],
        "info_count": risk_profile["info_count"],
    })

    # Generate PDF Report
    pdf_path = None
    try:
        notify("REPORT", "Generating executive PDF vulnerability assessment report...")
        pdf_path = generate_pdf_report(
            assessment=assessment_record,
            findings=deduped_findings,
            modules=module_records,
            attack_surface=attack_surface_data,
        )
        assessment_record["report_path"] = pdf_path
        notify("REPORT", f"Report successfully generated at: {pdf_path}")
    except Exception as e:
        logger.error(f"PDF report generation failed: {e}")
        notify("REPORT", f"PDF generation warning: {e}")

    # Generate JSON, CSV, and SARIF Exports
    try:
        export_assessment_json(assessment_record, deduped_findings, module_records, attack_surface_data)
        export_assessment_csv(assessment_record, deduped_findings)
        export_assessment_sarif(assessment_record, deduped_findings)
    except Exception as e:
        logger.debug(f"Export generation notice: {e}")

    # Update final assessment status in database
    completed_at_iso = datetime.now(timezone.utc).isoformat()
    assessment_record["completed_at"] = completed_at_iso
    assessment_record["current_module"] = "Complete"
    assessment_record["error_message"] = None
    db_manager.update_assessment(
        assessment_id,
        status="COMPLETED",
        end_time=assessment_record["end_time"],
        completed_at=completed_at_iso,
        current_module="Complete",
        error_message=None,
        risk_level=risk_profile["risk_level"],
        risk_score=risk_profile["risk_score"],
        security_score=risk_profile["security_score"],
        assessment_coverage=risk_profile["assessment_coverage"],
        assessment_status=risk_profile["assessment_status"],
        assessment_confidence=risk_profile.get("assessment_confidence", "HIGH"),
        assessment_warning=risk_profile.get("assessment_warning"),
        total_findings=risk_profile["total_findings"],
        critical_count=risk_profile["critical_count"],
        high_count=risk_profile["high_count"],
        medium_count=risk_profile["medium_count"],
        low_count=risk_profile["low_count"],
        info_count=risk_profile["info_count"],
        report_path=pdf_path,
    )

    score_text = (
        f"{risk_profile['security_score']}/100"
        if risk_profile["security_score"] is not None
        else f"Not scored: insufficient coverage ({risk_profile['assessment_coverage']}%)"
    )
    db_manager.log_audit_event(
        event_type="ASSESSMENT_COMPLETED",
        message=f"Assessment completed: Posture {score_text}, Coverage {risk_profile['assessment_coverage']}%",
        assessment_id=assessment_id,
        details={
            "score": risk_profile["security_score"],
            "coverage": risk_profile["assessment_coverage"],
            "total_findings": risk_profile["total_findings"],
        },
    )

    notify(
        "FINISH",
        f"Assessment complete! Security Posture: {score_text}, Coverage: {risk_profile['assessment_coverage']}%, Risk: {risk_profile['risk_level']}",
    )
    logger.info(f"SCAN WORKER COMPLETED: {assessment_id}")
    return assessment_record


def _mark_assessment_failed(assessment_id: str, message: str) -> None:
    """Persist a FAILED lifecycle transition with a readable error message."""
    now_iso = datetime.now(timezone.utc).isoformat()
    if not db_manager.get_assessment(assessment_id):
        try:
            db_manager.create_assessment(
                target=assessment_id,
                normalized_url=assessment_id,
                options={},
                assessment_id=assessment_id,
            )
        except Exception:
            pass
    try:
        db_manager.update_assessment(
            assessment_id,
            status="FAILED",
            current_module="Scan failed",
            end_time=now_iso,
            completed_at=now_iso,
            error_message=message,
        )
        db_manager.log_audit_event(
            event_type="ASSESSMENT_FAILED",
            message=f"Assessment failed: {message}",
            level="ERROR",
            assessment_id=assessment_id,
            details={"error": message},
        )
    except Exception as log_err:
        logger.error(f"Failed to persist failure state for {assessment_id}: {log_err}")


def _fail_timeout(
    assessment_id: str,
    target: str,
    opts: Dict[str, Any],
) -> Dict[str, Any]:
    """Mark the assessment FAILED because the overall scan deadline was exceeded."""
    max_duration = int(opts.get("max_duration", config.MAX_SCAN_DURATION or 900) or 900)
    error_message = (
        f"Scan timed out after {max_duration} seconds. The target was too slow or unresponsive "
        "and the assessment was stopped to avoid an indefinite hang. Check network access and server logs."
    )
    logger.error(f"Assessment {assessment_id} exceeded the {max_duration}s scan deadline.")
    try:
        db_manager.update_assessment(
            assessment_id,
            status="FAILED",
            assessment_status="TIMEOUT",
            current_module="Scan timed out",
            assessment_coverage=0.0,
            security_score=0.0,
            risk_level=None,
            assessment_confidence=None,
            error_message=error_message,
            completed_at=datetime.now(timezone.utc).isoformat(),
            end_time=datetime.now(timezone.utc).isoformat(),
        )
    except Exception as exc:
        logger.error(f"Failed to persist timeout state for {assessment_id}: {exc}")
    _mark_assessment_failed(assessment_id, error_message)
    return {
        "id": assessment_id,
        "target": target,
        "status": "FAILED",
        "error": error_message,
        "timed_out": True,
    }


_RUNNING_WORKERS = set()
_RUNNING_WORKERS_LOCK = threading.Lock()

_SCAN_EXECUTOR: Optional[ThreadPoolExecutor] = None
_SCAN_EXECUTOR_LOCK = threading.Lock()
_SCAN_EXECUTOR_MAX_WORKERS = 8


def _get_scan_executor() -> ThreadPoolExecutor:
    """Return the single shared worker pool used for all assessments.

    A single module-level ``ThreadPoolExecutor`` is created lazily and shared across
    all requests. Every assessment is submitted as exactly one task, and the in-memory
    ``_RUNNING_WORKERS`` registry guarantees that a page refresh or a duplicated API
    call can never spawn a second worker for the same assessment id.
    """
    global _SCAN_EXECUTOR
    with _SCAN_EXECUTOR_LOCK:
        if _SCAN_EXECUTOR is None:
            _SCAN_EXECUTOR = ThreadPoolExecutor(
                max_workers=_SCAN_EXECUTOR_MAX_WORKERS,
                thread_name_prefix="scan-worker",
            )
            logger.info(f"SCAN WORKER POOL STARTED: max_workers={_SCAN_EXECUTOR_MAX_WORKERS}")
    return _SCAN_EXECUTOR


def shutdown_scan_executor(wait: bool = True) -> None:
    """Shut down the shared scan worker pool (used during tests / app teardown).

    The module-level reference is cleared first so any subsequent scan submission
    lazily creates a fresh pool instead of submitting to a shut-down executor.
    """
    global _SCAN_EXECUTOR
    with _SCAN_EXECUTOR_LOCK:
        executor = _SCAN_EXECUTOR
        _SCAN_EXECUTOR = None
    if executor is not None:
        logger.info("SCAN WORKER POOL SHUTDOWN: draining pending tasks")
        executor.shutdown(wait=wait, cancel_futures=False)


def run_assessment_async(
    app: Any,
    assessment_id: str,
    target: str,
    options: Optional[Dict[str, Any]] = None,
) -> Optional[Future]:
    """Launch exactly one assessment worker via a shared ThreadPoolExecutor.

    The worker executes inside ``with app.app_context():`` so Flask-engine features
    (database sessions, config, url generation) are safe from background threads.
    A module-level registry guarantees a single live worker per assessment id: a
    second submission for an id already on the registry is refused and logged.
    """
    with _RUNNING_WORKERS_LOCK:
        already_started = assessment_id in _RUNNING_WORKERS
        if not already_started:
            _RUNNING_WORKERS.add(assessment_id)

    if already_started:
        logger.info(f"SCAN WORKER ALREADY RUNNING, skipped duplicate: {assessment_id}")
        return None

    def _worker() -> None:
        try:
            with app.app_context():
                logger.info(f"SCAN WORKER STARTED: {assessment_id} target={target}")
                result = execute_pipeline(
                    assessment_id=assessment_id,
                    target=target,
                    options=options or {},
                )
                if not isinstance(result, dict) or result.get("status") != "COMPLETED":
                    logger.warning(
                        f"SCAN WORKER FINISHED WITHOUT COMPLETE STATE: {assessment_id} -> {result}"
                    )
                else:
                    logger.info(f"SCAN WORKER COMPLETED: {assessment_id}")
        except Exception as exc:
            logger.error(
                f"SCAN WORKER FAILED: {assessment_id} -> {exc}",
                exc_info=True,
            )
            try:
                _mark_assessment_failed(assessment_id, str(exc) or exc.__class__.__name__)
            except Exception as mark_err:
                logger.error(f"Failed to persist worker failure for {assessment_id}: {mark_err}")
        finally:
            with _RUNNING_WORKERS_LOCK:
                _RUNNING_WORKERS.discard(assessment_id)
            logger.info(f"SCAN WORKER ENDED: {assessment_id}")

    try:
        future = _get_scan_executor().submit(_worker)
    except Exception as exc:
        with _RUNNING_WORKERS_LOCK:
            _RUNNING_WORKERS.discard(assessment_id)
        logger.error(
            f"SCAN WORKER SUBMISSION FAILED: {assessment_id} -> {exc}",
            exc_info=True,
        )
        try:
            _mark_assessment_failed(assessment_id, f"Scan worker failed to start: {exc}")
        except Exception:
            pass
        raise

    logger.info(f"SCAN WORKER SUBMITTED: {assessment_id}")
    return future
