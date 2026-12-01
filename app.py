"""Web Application Entry Point and Flask API for Web VAPT Framework.

Provides the web dashboard, real-time target validation API, scan launchpad,
findings catalog, attack surface mapping, remediation tracker, continuous monitoring,
comparative diff viewer, and multi-format report exports (PDF, JSON, CSV, SARIF).
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from werkzeug.exceptions import HTTPException

from config import config
from core.retest import compare_retest_assessments
from core.risk_engine import calculate_risk_profile
from core.scan_plan import CORE_MODULES
from core.owasp import OWASP_2025_CATEGORIES
from core.logging_config import get_logger
from exports.csv_exporter import export_assessment_csv
from exports.bug_bounty_markdown import export_bug_bounty_markdown
from exports.json_exporter import export_assessment_json
from exports.sarif_exporter import export_assessment_sarif
from modules.attack_surface import build_attack_surface
from modules.database_manager import db_manager
from modules.report_generator import generate_pdf_report, generate_retest_report_pdf
from modules.scanner import request_scan_stop, run_assessment_async
from modules.security_monitor import compare_assessments
from modules.target_validator import normalize_target, validate_target

logger = get_logger("app")


def create_app(test_config: Optional[Dict[str, Any]] = None) -> Flask:
    """Application factory for Flask."""
    app = Flask(
        __name__,
        template_folder=str(config.TEMPLATES_DIR),
        static_folder=str(config.STATIC_DIR),
    )

    app.config.update(
        SECRET_KEY=config.SECRET_KEY,
        DEBUG=config.FLASK_DEBUG,
    )

    if test_config:
        app.config.update(test_config)

    def safe_score_for_display(
        assessment: Dict[str, Any],
        modules: List[Dict[str, Any]],
    ) -> Optional[float]:
        try:
            coverage = float(assessment.get("assessment_coverage") or 0.0)
            score = float(assessment["security_score"])
        except (KeyError, TypeError, ValueError):
            return None
        completed_core = {
            str(module.get("module_name", ""))
            for module in modules
            if str(module.get("status", "")).upper().replace("_", " ") == "SUCCESS"
            and not module.get("errors")
        }
        if (
            str(assessment.get("assessment_status", "")).upper() == "PARTIAL"
            or coverage < 60.0
            or (score == 100.0 and (coverage < 80.0 or not all(name in completed_core for name in CORE_MODULES)))
        ):
            return None
        return score

    # During tests the shared db_manager singleton must read from the tests' temporary
    # database rather than the on-disk development database. The override is applied
    # before schema creation and stale-assessment recovery so every API touched by the
    # TestClient operates on isolated, disposable data.
    if test_config and test_config.get("DATABASE_PATH"):
        db_manager.set_db_path_override(test_config["DATABASE_PATH"])

    # Automatically initialize SQLite database schema and tables on application startup
    try:
        from database.db import init_db
        init_db(db_manager._resolved_db_path)
    except Exception as e:
        logger.error(f"Automatic database initialization error: {e}")

    # Recover assessments left stuck in PENDING/RUNNING by an earlier worker that is no
    # longer running (e.g. application restart, process kill, or crash mid-scan). This
    # ensures the UI never polls forever on orphaned scan records.
    try:
        recover_count = db_manager.recover_stale_assessments(stale_after_seconds=max(30, config.MAX_SCAN_DURATION + 30))
        if recover_count:
            logger.warning(f"Marked {recover_count} stale assessment(s) as FAILED at startup.")
    except Exception as e:
        logger.error(f"Stale assessment recovery failed at startup: {e}")

    # Security Headers Middleware
    @app.after_request
    def set_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com https://cdn.jsdelivr.net; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "img-src 'self' data: https:;"
        )
        return response

    # -------------------------------------------------------------
    # Page Routes
    # -------------------------------------------------------------
    @app.route("/", methods=["GET"])
    def index():
        """Render the home page with quick scan launcher and recent scans."""
        stats = db_manager.get_system_stats()
        recent_scans = db_manager.list_assessments(limit=5)
        for scan in recent_scans:
            modules = db_manager.get_module_results(scan["id"])
            completed = {
                str(module.get("module_name", ""))
                for module in modules
                if str(module.get("status", "")).upper().replace("_", " ") == "SUCCESS"
                and not module.get("errors")
            }
            scan["core_modules_ran"] = all(name in completed for name in CORE_MODULES)
        return render_template("index.html", stats=stats, recent_scans=recent_scans)

    @app.route("/dashboard", methods=["GET"])
    def dashboard():
        """Render security posture dashboard."""
        stats = db_manager.get_system_stats()
        recent_scans = db_manager.list_assessments(limit=10)
        for scan in recent_scans:
            module_results = db_manager.get_module_results(scan["id"])
            completed = {
                str(module.get("module_name", ""))
                for module in module_results
                if str(module.get("status", "")).upper().replace("_", " ") == "SUCCESS"
                and not module.get("errors")
            }
            scan["core_modules_ran"] = all(name in completed for name in CORE_MODULES)
            scan_findings = db_manager.get_findings(scan["id"])
            scan["owasp_categories"] = sorted({
                f"{item.get('owasp_id')}: {item.get('owasp_name')}"
                for item in scan_findings
                if item.get("owasp_id") and item.get("owasp_name")
            })
        return render_template("dashboard.html", stats=stats, scans=recent_scans)

    @app.route("/scan", methods=["GET"])
    def scan_page():
        """Render dedicated scan launch page."""
        return render_template(
            "scan.html",
            target=request.args.get("target", ""),
            retest_of=request.args.get("retest_of", ""),
        )

    @app.route("/scan/start", methods=["POST"])
    def start_scan():
        """Initiate target validation and launch asynchronous security assessment."""
        target_raw = request.form.get("target") or ""
        ports_raw = request.form.get("ports") or config.DEFAULT_PORT_RANGE
        timeout_raw = request.form.get("timeout") or config.DEFAULT_TIMEOUT
        has_consent = bool(request.form.get("authorized_consent") or request.form.get("consent"))
        engagement_profile = None

        if not target_raw and request.is_json:
            json_data = request.get_json(silent=True) or {}
            target_raw = json_data.get("target", "")
            ports_raw = json_data.get("ports", config.DEFAULT_PORT_RANGE)
            timeout_raw = json_data.get("timeout", config.DEFAULT_TIMEOUT)
            has_consent = bool(json_data.get("authorized_consent") or json_data.get("consent"))
        if request.is_json:
            engagement_profile = (request.get_json(silent=True) or {}).get("engagement_profile")
        elif any(request.form.get(key) for key in (
            "engagement_name", "engagement_type", "operator_name", "in_scope_domains",
            "in_scope_ips", "out_of_scope", "authorization_reference", "policy_reference",
            "window_start", "window_end",
        )):
            engagement_type = request.form.get("engagement_type", "").strip()
            engagement_profile = {
                "name": request.form.get("engagement_name", "").strip(),
                "type": engagement_type,
                "operator": request.form.get("operator_name", "").strip(),
                "in_scope_domains": request.form.get("in_scope_domains", ""),
                "in_scope_ips": request.form.get("in_scope_ips", ""),
                "out_of_scope": request.form.get("out_of_scope", ""),
                "authorization_reference": request.form.get("authorization_reference", "").strip(),
                "policy_reference": request.form.get("policy_reference", "").strip(),
                "window_start": request.form.get("window_start", ""),
                "window_end": request.form.get("window_end", ""),
                "request_rate_limit": request.form.get("request_rate_limit") or (
                    "0.2" if engagement_type == "Bug bounty" else "1.0"
                ),
            }
        if engagement_profile:
            from core.engagement import validate_engagement_profile

            profile_valid, profile_reason = validate_engagement_profile(engagement_profile, target_raw)
            if not profile_valid:
                db_manager.log_audit_event(
                    event_type="ENGAGEMENT_SCOPE_CHECK",
                    message=f"Engagement scope check failed for {target_raw}",
                    level="WARNING",
                    actor=str(engagement_profile.get("operator") or "UNKNOWN"),
                    details={
                        "operator": engagement_profile.get("operator"),
                        "profile_name": engagement_profile.get("name"),
                        "target": target_raw,
                        "scope_check_result": "FAIL",
                        "reason": profile_reason,
                    },
                )
                if request.is_json or request.headers.get("Accept") == "application/json":
                    return jsonify({"success": False, "error": profile_reason}), 403
                return render_template(
                    "error.html",
                    error_title="Engagement Scope Check Failed",
                    error_message=profile_reason,
                ), 403

        val_result = validate_target(target_raw, check_dns=False)
        if not val_result.get("is_valid"):
            if request.is_json or request.headers.get("Accept") == "application/json":
                return jsonify({"success": False, "error": val_result.get("reason")}), 400
            return render_template(
                "error.html",
                error_title="Target Validation Error",
                error_message=val_result.get("reason", "The specified target format is invalid. Only HTTP/HTTPS targets are supported."),
            ), 400

        # Mandatory authorization confirmation: never start a scan without explicit consent.
        if not has_consent:
            consent_err = (
                "You must confirm that you own the target or have explicit written permission "
                "to assess it before the scan can be launched."
            )
            if request.is_json or request.headers.get("Accept") == "application/json":
                return jsonify({"success": False, "error": consent_err}), 403
            return render_template(
                "error.html",
                error_title="Authorization Confirmation Required",
                error_message=consent_err,
            ), 403

        # Scope Check: Block localhost and private IP addresses unless AUTHORIZED_LAB_MODE is enabled.
        # Lab mode is a strict allow-list: only loopback hosts (localhost / 127.0.0.1 / ::1) qualify.
        from core.authorization import LOCAL_LAB_HOSTS, is_local_or_private_target
        hostname_lower = str(val_result.get("hostname", "")).lower().strip(".")
        if is_local_or_private_target(hostname_lower) and not (
            config.AUTHORIZED_LAB_MODE and hostname_lower in LOCAL_LAB_HOSTS
        ):
            scope_err = (
                f"Target '{val_result.get('hostname')}' is a local/private address. "
                "Scanning internal network addresses is disabled by default to prevent SSRF. "
                "Enable the Authorized Local Lab Mode setting in the server configuration to assess authorized local lab targets."
            )
            if request.is_json or request.headers.get("Accept") == "application/json":
                return jsonify({"success": False, "error": scope_err}), 403
            return render_template(
                "error.html",
                error_title="Target Scope Policy Restriction",
                error_message=scope_err,
            ), 403

        try:
            timeout_val = int(timeout_raw)
        except (ValueError, TypeError):
            timeout_val = config.DEFAULT_TIMEOUT

        normalized_url = val_result["normalized_url"]
        retest_of = (
            request.form.get("retest_of")
            or ((request.get_json(silent=True) or {}).get("retest_of") if request.is_json else None)
        )
        if retest_of:
            baseline = db_manager.get_assessment(str(retest_of))
            if not baseline or str(baseline.get("status", "")).upper() != "COMPLETED":
                return render_template(
                    "error.html",
                    error_title="Retest Baseline Unavailable",
                    error_message="A retest requires an existing completed baseline assessment.",
                ), 400
            baseline_target = normalize_target(
                str(baseline.get("normalized_url") or baseline.get("target") or "")
            )
            if baseline_target != normalized_url:
                return render_template(
                    "error.html",
                    error_title="Retest Target Mismatch",
                    error_message="A retest must assess the same normalized target as its baseline.",
                ), 400

        # Port sweeping is opt-in: it only runs when explicitly requested for
        # authorized lab targets, and is disabled by default to avoid aggressive scanning.
        port_scan_enabled = bool(request.form.get("port_scan")) or bool(request.form.get("port_sweep"))
        if request.is_json:
            port_scan_enabled = bool((request.json or {}).get("port_scan", False)) or port_scan_enabled

        options = {
            "ports": str(ports_raw),
            "timeout": timeout_val,
            "max_duration": config.MAX_SCAN_DURATION,
            "port_scan": port_scan_enabled,
            "ssl_check": True,
            "headers_check": True,
            "authorized_consent": has_consent,
            "engagement_profile": engagement_profile,
            "retest_of": str(retest_of) if retest_of else None,
        }

        assessment_id = db_manager.create_assessment(
            target=target_raw,
            normalized_url=normalized_url,
            options=options,
        )

        run_assessment_async(
            app=app,
            assessment_id=assessment_id,
            target=normalized_url,
            options=options,
        )

        if request.is_json or request.headers.get("Accept") == "application/json":
            return jsonify({
                "success": True,
                "assessment_id": assessment_id,
                "target": normalized_url,
                "status": "RUNNING",
                "warning": (
                    "Read the bug bounty program rules before scanning; automated scanning may be restricted."
                    if engagement_profile and engagement_profile.get("type") == "Bug bounty"
                    else None
                ),
            }), 201

        return redirect(url_for("view_assessment", assessment_id=assessment_id))

    @app.route("/assessment/<assessment_id>/stop", methods=["POST"])
    def stop_assessment(assessment_id: str):
        """Stop an active assessment between requests and at the next safe request boundary."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return jsonify({"success": False, "error": "Assessment not found"}), 404
        if str(assessment.get("status", "")).upper() != "RUNNING":
            return jsonify({"success": False, "error": "Assessment is not running"}), 409
        if not request_scan_stop(assessment_id):
            return jsonify({"success": False, "error": "Assessment stop signal is unavailable"}), 409
        return jsonify({"success": True, "message": "Stop requested; the current bounded module will finish or time out."}), 202

    @app.route("/assessment/<assessment_id>", methods=["GET"])
    def view_assessment(assessment_id: str):
        """View specific assessment details, metrics, findings, and module logs."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return render_template(
                "error.html",
                error_title="Assessment Not Found",
                error_message=f"No assessment record found with ID '{assessment_id}'.",
            ), 404

        findings = db_manager.get_findings(assessment_id)
        module_results = db_manager.get_module_results(assessment_id)
        completed = {
            str(module.get("module_name", ""))
            for module in module_results
            if str(module.get("status", "")).upper().replace("_", " ") == "SUCCESS"
            and not module.get("errors")
        }
        assessment["security_score"] = safe_score_for_display(assessment, module_results)

        return render_template(
            "result.html",
            assessment=assessment,
            findings=findings,
            modules=module_results,
            core_modules_ran=all(name in completed for name in CORE_MODULES),
        )

    @app.route("/assessment/<assessment_id>/finding-review", methods=["POST"])
    def review_finding(assessment_id: str):
        """Record a required, target-scoped human review and recalculate posture."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return render_template(
                "error.html",
                error_title="Assessment Not Found",
                error_message="The assessment for this finding review does not exist.",
            ), 404
        if str(assessment.get("status", "")).upper() != "COMPLETED":
            return render_template(
                "error.html",
                error_title="Assessment Still Running",
                error_message="Findings can only be marked after the assessment has completed.",
            ), 409

        fingerprint = str(request.form.get("fingerprint") or "").strip()
        decision = str(request.form.get("decision") or "").strip().upper()
        reviewer = str(request.form.get("reviewer") or "").strip()
        note = str(request.form.get("note") or "").strip()
        if decision not in {"FALSE_POSITIVE", "ACCEPTED_RISK"} or not reviewer or not note:
            return render_template(
                "error.html",
                error_title="Finding Review Incomplete",
                error_message="Choose a review decision and provide both your name and a review note.",
            ), 400

        findings = db_manager.get_findings(assessment_id)
        finding = next(
            (item for item in findings if item.get("fingerprint") == fingerprint),
            None,
        )
        if not finding:
            return render_template(
                "error.html",
                error_title="Finding Not Found",
                error_message="The selected fingerprint is not part of this assessment.",
            ), 404

        target = assessment.get("normalized_url") or assessment.get("target") or ""
        db_manager.save_finding_review(target, fingerprint, decision, reviewer, note)
        reviewed_findings = db_manager.get_findings(assessment_id)
        profile = calculate_risk_profile(
            reviewed_findings,
            module_results=db_manager.get_module_results(assessment_id),
        )
        db_manager.update_assessment(
            assessment_id,
            risk_level=profile["risk_level"],
            risk_score=profile["risk_score"],
            security_score=profile["security_score"],
            total_findings=profile["total_findings"],
            critical_count=profile["critical_count"],
            high_count=profile["high_count"],
            medium_count=profile["medium_count"],
            low_count=profile["low_count"],
            info_count=profile["info_count"],
        )
        db_manager.log_audit_event(
            event_type="FINDING_HUMAN_REVIEW",
            message=f"Finding {fingerprint} marked {decision}",
            actor=reviewer,
            assessment_id=assessment_id,
            details={"target": target, "fingerprint": fingerprint, "decision": decision},
        )
        return redirect(url_for("view_assessment", assessment_id=assessment_id))

    @app.route("/assessment/<assessment_id>/retest-report", methods=["GET"])
    def download_retest_report(assessment_id: str):
        """Generate the PDF comparison associated with a completed retest assessment."""
        after = db_manager.get_assessment(assessment_id)
        if not after:
            return render_template(
                "error.html",
                error_title="Retest Assessment Not Found",
                error_message="The retest assessment does not exist.",
            ), 404
        before_id = (after.get("options") or {}).get("retest_of")
        if not before_id:
            return render_template(
                "error.html",
                error_title="Retest Baseline Missing",
                error_message="This assessment was not launched as a retest.",
            ), 400
        before = db_manager.get_assessment(str(before_id))
        if not before:
            return render_template(
                "error.html",
                error_title="Retest Baseline Not Found",
                error_message="The baseline assessment for this retest no longer exists.",
            ), 404
        try:
            comparison = compare_retest_assessments(
                before,
                after,
                db_manager.get_findings(str(before_id)),
                db_manager.get_findings(assessment_id),
                db_manager.get_module_results(assessment_id),
            )
        except ValueError as exc:
            return render_template(
                "error.html",
                error_title="Retest Comparison Unavailable",
                error_message=str(exc),
            ), 409

        report_path = generate_retest_report_pdf(comparison, before, after)
        return send_file(
            report_path,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"Retest_{str(before_id)[:8]}_{assessment_id[:8]}.pdf",
        )

    @app.route("/findings", methods=["GET"])
    def findings_page():
        """Render global findings catalog across all scans."""
        severity = request.args.get("severity")
        category = request.args.get("category")
        owasp_id = request.args.get("owasp_id")
        search = request.args.get("search")
        findings = db_manager.list_all_findings(
            limit=100, severity=severity, category=category, search=search, owasp_id=owasp_id
        )
        return render_template(
            "findings.html",
            findings=findings,
            severity_filter=severity,
            category_filter=category,
            owasp_filter=owasp_id,
            owasp_categories=OWASP_2025_CATEGORIES,
            search_query=search,
        )

    @app.route("/attack-surface", methods=["GET"])
    @app.route("/attack-surface/<assessment_id>", methods=["GET"])
    def attack_surface_page(assessment_id: Optional[str] = None):
        """Render external attack surface map."""
        surface_data = None
        target_assessment = None
        if assessment_id:
            target_assessment = db_manager.get_assessment(assessment_id)
            surface_data = db_manager.get_attack_surface(assessment_id)
        else:
            latest_scans = db_manager.list_assessments(limit=1, status="COMPLETED")
            if latest_scans:
                target_assessment = latest_scans[0]
                assessment_id = target_assessment["id"]
                surface_data = db_manager.get_attack_surface(assessment_id)

        # Ensure surface data is synthesized and up-to-date with stored module results
        if target_assessment and assessment_id:
            module_results = db_manager.get_module_results(assessment_id)
            if module_results:
                findings = db_manager.get_findings(assessment_id)
                rebuilt_surface = build_attack_surface(
                    target=target_assessment.get("normalized_url") or target_assessment.get("target"),
                    module_records=module_results,
                    findings=findings,
                )
                db_manager.save_attack_surface(assessment_id, rebuilt_surface)
                surface_data = rebuilt_surface
            elif not surface_data:
                surface_data = db_manager.get_attack_surface(assessment_id)

        return render_template(
            "attack_surface.html",
            attack_surface=surface_data,
            assessment_id=assessment_id,
        )

    @app.route("/remediation", methods=["GET"])
    def remediation_page():
        """Render remediation lifecycle tracker."""
        status_filter = request.args.get("status")
        items = db_manager.list_remediation_items(status=status_filter)
        return render_template(
            "remediation.html",
            remediation_items=items,
            status_filter=status_filter,
        )

    @app.route("/remediation/update", methods=["POST"])
    def update_remediation():
        """Update finding remediation status via form submission."""
        fp = request.form.get("finding_fingerprint", "")
        status = request.form.get("status", "OPEN")
        owner = request.form.get("owner")
        notes = request.form.get("notes")

        if fp:
            db_manager.update_remediation_status(
                finding_fingerprint=fp,
                status=status,
                owner=owner,
                notes=notes,
            )
        return redirect(url_for("remediation_page"))

    @app.route("/monitoring", methods=["GET"])
    def monitoring_page():
        """Render continuous security monitoring schedules."""
        schedules = db_manager.list_monitoring_schedules()
        return render_template("monitoring.html", schedules=schedules)

    @app.route("/monitoring/create", methods=["POST"])
    def create_monitoring():
        """Create new continuous monitoring schedule."""
        target = request.form.get("target", "")
        interval = int(request.form.get("interval_minutes", 1440))
        ports = request.form.get("ports", config.DEFAULT_PORT_RANGE)

        if target:
            db_manager.create_monitoring_schedule(
                target=target,
                interval_minutes=interval,
                options={"ports": ports},
            )
        return redirect(url_for("monitoring_page"))

    @app.route("/compare", methods=["GET"])
    def compare_page():
        """Render comparison diff between two assessments."""
        scan_a = request.args.get("scan_a")
        scan_b = request.args.get("scan_b")

        if not scan_a or not scan_b:
            # Pick latest two completed scans if not specified
            recent = db_manager.list_assessments(limit=2, status="COMPLETED")
            if len(recent) >= 2:
                scan_a = recent[1]["id"]
                scan_b = recent[0]["id"]
            else:
                return render_template(
                    "error.html",
                    error_title="Comparison Unavailable",
                    error_message="At least two completed assessment scans are required for comparative diffing.",
                ), 400

        comparison = compare_assessments(scan_a, scan_b)
        return render_template("compare.html", comparison=comparison)

    @app.route("/history", methods=["GET"])
    def history():
        """Render assessment audit history."""
        status_filter = request.args.get("status")
        scans = db_manager.list_assessments(limit=50, status=status_filter)
        for scan in scans:
            modules = db_manager.get_module_results(scan["id"])
            completed = {
                str(module.get("module_name", ""))
                for module in modules
                if str(module.get("status", "")).upper().replace("_", " ") == "SUCCESS"
                and not module.get("errors")
            }
            scan["core_modules_ran"] = all(name in completed for name in CORE_MODULES)
        return render_template("history.html", scans=scans, status_filter=status_filter)

    # -------------------------------------------------------------
    # Export & Download Endpoints
    # -------------------------------------------------------------
    @app.route("/assessment/<assessment_id>/report", methods=["GET"])
    @app.route("/assessment/<assessment_id>/export/pdf", methods=["GET"])
    def download_report(assessment_id: str):
        """Download or stream generated PDF assessment report."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return render_template(
                "error.html",
                error_title="Report Not Found",
                error_message="Assessment ID does not exist.",
            ), 404

        # Always regenerate on download so reports created by older generators cannot
        # remain cached after taxonomy, scoring, or layout fixes.
        findings = db_manager.get_findings(assessment_id)
        module_results = db_manager.get_module_results(assessment_id)
        attack_surface = db_manager.get_attack_surface(assessment_id)
        if not attack_surface and module_results:
            attack_surface = build_attack_surface(
                target=assessment.get("normalized_url") or assessment.get("target"),
                module_records=module_results,
                findings=findings,
            )
            db_manager.save_attack_surface(assessment_id, attack_surface)
        try:
            previous_path = assessment.get("report_path")
            output_path = Path(previous_path) if previous_path else None
            report_path = generate_pdf_report(
                assessment=assessment,
                findings=findings,
                modules=module_results,
                output_path=output_path,
                attack_surface=attack_surface,
            )
            db_manager.update_assessment(assessment_id, report_path=report_path)
        except Exception as e:
            logger.error(f"On-demand PDF generation failed for {assessment_id}: {e}")
            return render_template(
                "error.html",
                error_title="Report Generation Error",
                error_message=f"Could not generate PDF report: {e}",
            ), 500

        download_name = f"VAPT_Report_{assessment_id[:8]}_{datetime.now().strftime('%Y%m%d')}.pdf"
        return send_file(
            report_path,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=download_name,
        )

    @app.route("/assessment/<assessment_id>/export/json", methods=["GET"])
    def download_json_export(assessment_id: str):
        """Download complete machine-readable assessment JSON."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return jsonify({"success": False, "error": "Assessment not found"}), 404

        findings = db_manager.get_findings(assessment_id)
        modules = db_manager.get_module_results(assessment_id)
        attack_surface = db_manager.get_attack_surface(assessment_id)
        assessment["security_score"] = safe_score_for_display(assessment, modules)

        json_path = export_assessment_json(assessment, findings, modules, attack_surface)
        download_name = f"assessment_{assessment_id[:8]}.json"
        return send_file(json_path, mimetype="application/json", as_attachment=True, download_name=download_name)

    @app.route("/assessment/<assessment_id>/export/csv", methods=["GET"])
    def download_csv_export(assessment_id: str):
        """Download tabular normalized findings CSV."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return jsonify({"success": False, "error": "Assessment not found"}), 404

        findings = db_manager.get_findings(assessment_id)
        csv_path = export_assessment_csv(assessment, findings)
        download_name = f"findings_{assessment_id[:8]}.csv"
        return send_file(csv_path, mimetype="text/csv", as_attachment=True, download_name=download_name)

    @app.route("/assessment/<assessment_id>/export/sarif", methods=["GET"])
    def download_sarif_export(assessment_id: str):
        """Download OASIS SARIF v2.1.0 standard export."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return jsonify({"success": False, "error": "Assessment not found"}), 404

        findings = db_manager.get_findings(assessment_id)
        sarif_path = export_assessment_sarif(assessment, findings)
        download_name = f"assessment_{assessment_id[:8]}.sarif"
        return send_file(sarif_path, mimetype="application/json", as_attachment=True, download_name=download_name)

    @app.route("/assessment/<assessment_id>/export/bug-bounty", methods=["GET"])
    def download_bug_bounty_export(assessment_id: str):
        """Download a Markdown template containing only Confirmed-confidence findings."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return jsonify({"success": False, "error": "Assessment not found"}), 404
        findings = db_manager.get_findings(assessment_id)
        markdown_path = export_bug_bounty_markdown(assessment, findings)
        return send_file(
            markdown_path,
            mimetype="text/markdown",
            as_attachment=True,
            download_name=f"bug_bounty_findings_{assessment_id[:8]}.md",
        )

    @app.route("/assessment/<assessment_id>/delete", methods=["POST"])
    def delete_assessment(assessment_id: str):
        """Delete an assessment and all associated findings."""
        deleted = db_manager.delete_assessment(assessment_id)
        if request.is_json or request.headers.get("Accept") == "application/json":
            return jsonify({"success": deleted}), 200 if deleted else 404
        return redirect(url_for("history"))

    @app.route("/assessment/<assessment_id>/rerun", methods=["POST"])
    def rerun_assessment(assessment_id: str):
        """Rerun a previously executed assessment with identical options."""
        old_assessment = db_manager.get_assessment(assessment_id)
        if not old_assessment:
            return render_template(
                "error.html",
                error_title="Assessment Not Found",
                error_message=f"Cannot rerun non-existent assessment '{assessment_id}'.",
            ), 404

        target = old_assessment.get("target") or old_assessment.get("normalized_url")
        options = old_assessment.get("options") or {}

        new_id = db_manager.create_assessment(
            target=target,
            normalized_url=old_assessment.get("normalized_url", target),
            options=options,
        )

        run_assessment_async(
            app=app,
            assessment_id=new_id,
            target=old_assessment.get("normalized_url", target),
            options=options,
        )

        if request.is_json or request.headers.get("Accept") == "application/json":
            return jsonify({"success": True, "new_assessment_id": new_id}), 201

        return redirect(url_for("view_assessment", assessment_id=new_id))

    # -------------------------------------------------------------
    # REST API Endpoints
    # -------------------------------------------------------------
    @app.route("/api/health", methods=["GET"])
    def health_check():
        """Health check endpoint providing runtime and database status."""
        db_ok = True
        try:
            db_manager.get_system_stats()
        except Exception:
            db_ok = False

        return jsonify({
            "status": "healthy" if db_ok else "degraded",
            "framework": config.PROJECT_NAME,
            "version": config.VERSION,
            "database": "connected" if db_ok else "disconnected",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }), 200 if db_ok else 503

    @app.route("/api/stats", methods=["GET"])
    def api_get_stats():
        """REST API endpoint returning aggregate framework statistics."""
        stats = db_manager.get_system_stats()
        return jsonify({"success": True, "stats": stats}), 200

    @app.route("/api/target/validate", methods=["POST"])
    def api_validate_target():
        """REST API endpoint to validate a target in real-time."""
        data = request.get_json(silent=True) or {}
        target = data.get("target") or request.form.get("target") or ""
        check_dns = bool(data.get("check_dns", False))

        val = validate_target(target, check_dns=check_dns)
        return jsonify(val), 200 if val.get("is_valid") else 400

    @app.route("/api/assessment/<assessment_id>", methods=["GET"])
    def api_get_assessment(assessment_id: str):
        """REST API endpoint to retrieve full assessment JSON."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return jsonify({"success": False, "error": "Assessment not found"}), 404

        findings = db_manager.get_findings(assessment_id)
        modules = db_manager.get_module_results(assessment_id)
        attack_surface = db_manager.get_attack_surface(assessment_id)

        return jsonify({
            "success": True,
            "assessment": assessment,
            "findings": findings,
            "modules": modules,
            "attack_surface": attack_surface,
        }), 200

    @app.route("/api/assessment/<assessment_id>/status", methods=["GET"])
    @app.route("/api/assessments/<assessment_id>/status", methods=["GET"])
    def api_get_assessment_status(assessment_id: str):
        """REST API endpoint for polling live scan execution status."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return jsonify({"success": False, "error": "Assessment not found"}), 404

        status = assessment.get("status", "PENDING")
        coverage = assessment.get("assessment_coverage")
        if coverage is None:
            coverage = 0.0
        modules = db_manager.get_module_results(assessment_id)
        displayed_score = safe_score_for_display(assessment, modules)

        if status in ("PENDING", "RUNNING"):
            confidence = None
            warning = None
            stage_status = assessment.get("current_module") or assessment.get("assessment_status") or ("Waiting to start" if status == "PENDING" else "Running")
        else:
            confidence = assessment.get("assessment_confidence")
            warning = assessment.get("assessment_warning")
            stage_status = assessment.get("current_module") or assessment.get("assessment_status") or status

        return jsonify({
            "success": True,
            "id": assessment_id,
            "status": status,
            "risk_level": assessment.get("risk_level"),
            "security_score": displayed_score,
            "assessment_coverage": coverage,
            "coverage": coverage,
            "assessment_status": stage_status,
            "current_module": stage_status,
            "assessment_confidence": confidence,
            "assessment_warning": warning,
            "total_findings": assessment.get("total_findings", 0),
            "findings_count": assessment.get("total_findings", 0),
            "critical_count": assessment.get("critical_count", 0),
            "high_count": assessment.get("high_count", 0),
            "medium_count": assessment.get("medium_count", 0),
            "low_count": assessment.get("low_count", 0),
            "info_count": assessment.get("info_count", 0),
            "error_message": assessment.get("error_message"),
            "completed_at": assessment.get("completed_at"),
            "updated_at": assessment.get("updated_at"),
            "report_available": bool(assessment.get("report_path")),
        }), 200

    @app.route("/api/assessment/<assessment_id>/run", methods=["POST"])
    @app.route("/api/assessments/<assessment_id>/run", methods=["POST"])
    def api_run_assessment(assessment_id: str):
        """REST API endpoint to trigger or retry execution of an assessment."""
        assessment = db_manager.get_assessment(assessment_id)
        if not assessment:
            return jsonify({"success": False, "error": "Assessment not found"}), 404

        current_status = assessment.get("status", "PENDING")
        if current_status == "RUNNING":
            return jsonify({"success": False, "message": "Assessment is already running", "id": assessment_id}), 409
        if current_status == "COMPLETED":
            return jsonify({"success": False, "message": "Assessment already completed; create a new scan to re-assess", "id": assessment_id}), 409

        target = assessment.get("normalized_url") or assessment.get("target")
        options = assessment.get("options") or {}
        options.setdefault("max_duration", config.MAX_SCAN_DURATION)

        run_assessment_async(
            app=app,
            assessment_id=assessment_id,
            target=target,
            options=options,
        )
        return jsonify({"success": True, "message": "Assessment execution initiated", "id": assessment_id, "status": "RUNNING"}), 200

    @app.route("/api/assessments", methods=["POST"])
    def api_create_assessment():
        """REST endpoint to create an assessment and immediately start exactly one worker.

        Request JSON:
            target: URL to assess (required)
            ports, timeout, max_duration, port_scan, authorized_consent: optional scan options
        """
        data = request.get_json(silent=True) or {}
        target_raw = str(data.get("target") or "").strip()
        if not target_raw:
            return jsonify({"success": False, "error": "target is required"}), 400

        val_result = validate_target(target_raw, check_dns=False)
        if not val_result.get("is_valid"):
            return jsonify({"success": False, "error": val_result.get("reason", "Invalid target format")}), 400

        # Mandatory authorization confirmation for API-driven launches.
        if not (data.get("authorized_consent") or data.get("consent")):
            return jsonify({
                "success": False,
                "error": "You must confirm that you own the target or have explicit written permission to assess it before the scan can be launched.",
            }), 403

        from core.authorization import LOCAL_LAB_HOSTS, is_local_or_private_target
        hostname_lower = str(val_result.get("hostname", "")).lower().strip(".")
        if is_local_or_private_target(hostname_lower) and not (
            config.AUTHORIZED_LAB_MODE and hostname_lower in LOCAL_LAB_HOSTS
        ):
            return jsonify({
                "success": False,
                "error": f"Target '{val_result.get('hostname')}' is a local/private address. Only loopback lab hosts (localhost / 127.0.0.1) are permitted under Authorized Local Lab Mode.",
            }), 403

        try:
            timeout_val = int(data.get("timeout", config.DEFAULT_TIMEOUT))
        except (ValueError, TypeError):
            timeout_val = config.DEFAULT_TIMEOUT
        try:
            max_duration = int(data.get("max_duration", config.MAX_SCAN_DURATION))
        except (ValueError, TypeError):
            max_duration = config.MAX_SCAN_DURATION

        options = {
            "ports": str(data.get("ports", config.DEFAULT_PORT_RANGE)),
            "timeout": timeout_val,
            "max_duration": max_duration,
            "port_scan": bool(data.get("port_scan", False)),
            "ssl_check": True,
            "headers_check": True,
            "authorized_consent": bool(data.get("authorized_consent") or data.get("consent")),
        }

        normalized_url = val_result["normalized_url"]
        assessment_id = db_manager.create_assessment(
            target=target_raw,
            normalized_url=normalized_url,
            options=options,
        )

        run_assessment_async(
            app=app,
            assessment_id=assessment_id,
            target=normalized_url,
            options=options,
        )

        return jsonify({
            "success": True,
            "id": assessment_id,
            "target": normalized_url,
            "status": "RUNNING",
            "coverage": 0.0,
            "current_module": "Starting scan",
        }), 201

    @app.route("/api/authorizations", methods=["GET", "POST"])
    def api_authorizations():
        """List or create target authorizations."""
        if request.method == "POST":
            data = request.get_json(silent=True) or request.form.to_dict()
            target = data.get("target")
            authorized_by = data.get("authorized_by")
            if not target or not authorized_by:
                return jsonify({"success": False, "error": "Target and authorized_by are required."}), 400
            
            auth_id = db_manager.create_authorization(
                target=target,
                authorized_by=authorized_by,
                scope=data.get("scope", "TARGET_DOMAIN"),
                client_id=data.get("client_id"),
                project_id=data.get("project_id"),
                start_date=data.get("start_date"),
                end_date=data.get("end_date"),
                allowed_ports=data.get("allowed_ports"),
                notes=data.get("notes"),
            )
            return jsonify({"success": True, "authorization_id": auth_id}), 201
        
        auths = db_manager.list_authorizations()
        return jsonify({"success": True, "authorizations": auths}), 200

    @app.route("/api/authorizations/<auth_id>/revoke", methods=["POST"])
    def api_revoke_authorization(auth_id: str):
        """Revoke an active target authorization."""
        revoked = db_manager.revoke_authorization(auth_id)
        return jsonify({"success": revoked}), 200 if revoked else 404

    @app.route("/api/clients", methods=["GET", "POST"])
    def api_clients():
        """List or create client records."""
        if request.method == "POST":
            data = request.get_json(silent=True) or request.form.to_dict()
            name = data.get("name")
            org = data.get("organization", name)
            if not name:
                return jsonify({"success": False, "error": "Client name is required."}), 400
            cid = db_manager.create_client(
                name=name,
                organization=org,
                contact_email=data.get("contact_email"),
                notes=data.get("notes"),
            )
            return jsonify({"success": True, "client_id": cid}), 201
        
        clients = db_manager.list_clients()
        return jsonify({"success": True, "clients": clients}), 200

    @app.route("/api/projects", methods=["GET", "POST"])
    def api_projects():
        """List or create project records."""
        if request.method == "POST":
            data = request.get_json(silent=True) or request.form.to_dict()
            client_id = data.get("client_id")
            name = data.get("name")
            if not client_id or not name:
                return jsonify({"success": False, "error": "client_id and name are required."}), 400
            pid = db_manager.create_project(
                client_id=client_id,
                name=name,
                description=data.get("description"),
            )
            return jsonify({"success": True, "project_id": pid}), 201
        
        client_id_filter = request.args.get("client_id")
        projects = db_manager.list_projects(client_id=client_id_filter)
        return jsonify({"success": True, "projects": projects}), 200

    @app.route("/api/retest", methods=["POST"])
    def api_record_retest():
        """Record retesting verification results for a finding."""
        data = request.get_json(silent=True) or request.form.to_dict()
        fp = data.get("finding_fingerprint")
        aid = data.get("assessment_id")
        status = data.get("status", "VERIFIED")
        if not fp or not aid:
            return jsonify({"success": False, "error": "finding_fingerprint and assessment_id required."}), 400
        
        rid = db_manager.create_retest(
            finding_fingerprint=fp,
            assessment_id=aid,
            status=status,
            previous_evidence=data.get("previous_evidence", ""),
            new_evidence=data.get("new_evidence", ""),
            notes=data.get("notes"),
        )
        return jsonify({"success": True, "retest_id": rid}), 201

    @app.route("/api/retests/<finding_fingerprint>", methods=["GET"])
    def api_get_retests(finding_fingerprint: str):
        """Get retesting history for a finding."""
        retests = db_manager.get_retests_for_finding(finding_fingerprint)
        return jsonify({"success": True, "retests": retests}), 200

    @app.route("/api/audit-logs", methods=["GET"])
    def api_list_audit_logs():
        """Retrieve recent security audit logs."""
        logs = db_manager.list_audit_logs(limit=50)
        return jsonify({"success": True, "audit_logs": logs}), 200
    @app.errorhandler(404)
    def handle_404(e):
        if request.path.startswith("/api/"):
            return jsonify({"success": False, "error": "Resource not found"}), 404
        return render_template(
            "error.html",
            error_title="Page Not Found (404)",
            error_message="The requested resource or security endpoint could not be found.",
        ), 404

    @app.errorhandler(500)
    def handle_500(e):
        logger.error(f"Internal Server Error: {e}")
        if request.path.startswith("/api/"):
            return jsonify({"success": False, "error": "Internal server error"}), 500
        return render_template(
            "error.html",
            error_title="Internal Server Error (500)",
            error_message="An unexpected error occurred during security processing.",
        ), 500

    @app.errorhandler(Exception)
    def handle_unhandled_exception(e):
        if isinstance(e, HTTPException):
            return e
        logger.error(f"Unhandled exception: {e}", exc_info=True)
        if request.path.startswith("/api/"):
            return jsonify({"success": False, "error": "Internal processing failure"}), 500
        return render_template(
            "error.html",
            error_title="System Exception",
            error_message="A system exception occurred. Detailed diagnostics logged.",
        ), 500

    return app


# Application singleton
app = create_app()

if __name__ == "__main__":
    import sys
    use_waitress = os.getenv("USE_WAITRESS", "false").lower() in ("true", "1", "yes") or "--waitress" in sys.argv
    if use_waitress:
        try:
            from waitress import serve
            print(f"[*] Starting Web VAPT Framework with Waitress on http://{config.FLASK_HOST}:{config.FLASK_PORT}")
            serve(app, host=config.FLASK_HOST, port=config.FLASK_PORT)
        except ImportError:
            print("[-] Waitress not installed, falling back to Flask development server.")
            app.run(host=config.FLASK_HOST, port=config.FLASK_PORT, debug=config.FLASK_DEBUG)
    else:
        app.run(host=config.FLASK_HOST, port=config.FLASK_PORT, debug=config.FLASK_DEBUG)
