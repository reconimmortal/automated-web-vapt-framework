"""Database Manager module for Web VAPT Framework.

Provides thread-safe high-level CRUD operations, assessment lifecycle management,
finding persistence, attack surface mapping, remediation tracking, and system stats.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from database.db import db_session, get_db_connection, init_db
from core.exceptions import DatabaseError
from core.logging_config import get_logger
from core.redaction import redact_sensitive_data, safe_json_dumps
from core.scan_plan import CORE_MODULES, MODULE_ORDER

logger = get_logger("database_manager")


class DatabaseManager:
    """Thread-safe SQLite database manager for assessments, findings, and security telemetry."""

    # Class-level override used by the Flask application factory to isolate the shared
    # db_manager singleton onto a temporary database during testing. When set, any
    # method invoked with self.db_path=None resolves to this override instead of the
    # global config database path.
    _db_path_override: Optional[Union[str, Path]] = None

    @classmethod
    def set_db_path_override(cls, path: Optional[Union[str, Path]]) -> None:
        cls._db_path_override = path

    @classmethod
    def clear_db_path_override(cls) -> None:
        cls._db_path_override = None

    @property
    def _resolved_db_path(self) -> Optional[Union[str, Path]]:
        return self.db_path if self.db_path is not None else self._db_path_override

    def __init__(self, db_path: Optional[Union[str, Path]] = None) -> None:
        self.db_path = db_path
        try:
            init_db(self._resolved_db_path)
        except Exception as e:
            logger.error(f"Failed to auto-initialize database: {e}")

    # -------------------------------------------------------------
    # Assessments CRUD
    # -------------------------------------------------------------
    def create_assessment(
        self,
        target: str,
        normalized_url: str,
        options: Optional[Dict[str, Any]] = None,
        assessment_id: Optional[str] = None,
    ) -> str:
        """Register a new assessment in the database."""
        scan_id = assessment_id or str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        options_json = json.dumps(options or {})

        query = """
            INSERT INTO assessments (
                id, target, normalized_url, status, start_time,
                risk_level, risk_score, security_score, assessment_coverage, assessment_status,
                assessment_confidence, total_findings,
                critical_count, high_count, medium_count, low_count, info_count,
                options_json, current_module, error_message, completed_at, updated_at, created_at
            ) VALUES (?, ?, ?, 'PENDING', ?, NULL, NULL, NULL, 0.0, 'PENDING', NULL, 0, 0, 0, 0, 0, 0, ?, 'Waiting to start', NULL, NULL, ?, ?);
        """
        try:
            with db_session(self._resolved_db_path) as conn:
                conn.execute(
                    query,
                    (scan_id, target, normalized_url, now, options_json, now, now),
                )
            logger.info(f"Created assessment record: {scan_id} for target {normalized_url}")
            return scan_id
        except Exception as e:
            logger.error(f"Failed to create assessment {scan_id}: {e}")
            raise DatabaseError(f"Assessment creation failed: {e}") from e

    def update_assessment(self, assessment_id: str, **kwargs: Any) -> bool:
        """Update fields of an assessment record."""
        if not kwargs:
            return True

        allowed_fields = {
            "status",
            "end_time",
            "risk_level",
            "risk_score",
            "security_score",
            "assessment_coverage",
            "assessment_status",
            "assessment_confidence",
            "assessment_warning",
            "authorization_id",
            "project_id",
            "scan_profile",
            "total_findings",
            "critical_count",
            "high_count",
            "medium_count",
            "low_count",
            "info_count",
            "report_path",
            "options_json",
            "current_module",
            "error_message",
            "completed_at",
            "updated_at",
        }

        updates = []
        values = []
        now_iso = datetime.now(timezone.utc).isoformat()
        updates.append("updated_at = ?")
        values.append(now_iso)
        for key, val in kwargs.items():
            if key in allowed_fields:
                updates.append(f"{key} = ?")
                if isinstance(val, (dict, list)):
                    values.append(json.dumps(val))
                else:
                    values.append(val)

        if not updates:
            return True

        values.append(assessment_id)
        query = f"UPDATE assessments SET {', '.join(updates)} WHERE id = ?;"

        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, tuple(values))
                return cursor.rowcount > 0
        except Exception as e:
            logger.error(f"Failed to update assessment {assessment_id}: {e}")
            raise DatabaseError(f"Assessment update failed: {e}") from e

    @staticmethod
    def _enrich_assessment_record(data: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize assessment record fields for display without fabricating terminal states.

        Legacy logic defaulted NULL coverage to 100.0 and treated coverage >= 90 as
        "COMPLETE"/"HIGH", which made pending/running scans look finished. Only stored
        values are surfaced now; non-terminal scans show placeholders until COMPLETED.
        """
        cov = data.get("assessment_coverage")
        if cov is None:
            data["assessment_coverage"] = None
        else:
            try:
                data["assessment_coverage"] = round(float(cov), 1)
            except (ValueError, TypeError):
                data["assessment_coverage"] = 0.0

        data.setdefault("current_module", "Waiting to start")
        data.setdefault("error_message", None)
        data.setdefault("completed_at", None)

        status = str(data.get("status", "")).upper()
        if not data.get("assessment_status"):
            if status in ("PENDING", "RUNNING"):
                data["assessment_status"] = status
            elif status in ("COMPLETED", "FAILED"):
                data["assessment_status"] = status
        if not data.get("assessment_confidence"):
            data["assessment_confidence"] = None

        return data

    def get_assessment(self, assessment_id: str) -> Optional[Dict[str, Any]]:
        """Fetch a single assessment record by ID with parsed JSON fields."""
        query = "SELECT * FROM assessments WHERE id = ?;"
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, (assessment_id,))
                row = cursor.fetchone()
                if not row:
                    return None
                data = dict(row)
                if data.get("options_json"):
                    try:
                        data["options"] = json.loads(data["options_json"])
                    except Exception:
                        data["options"] = {}
                return self._enrich_assessment_record(data)
        except Exception as e:
            logger.error(f"Failed to retrieve assessment {assessment_id}: {e}")
            raise DatabaseError(f"Failed to get assessment: {e}") from e

    def list_assessments(
        self,
        limit: int = 50,
        offset: int = 0,
        status: Optional[str] = None,
        target: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List assessment history with pagination, target, and status filters."""
        params: List[Any] = []
        where_clauses = []
        if status:
            where_clauses.append("status = ?")
            params.append(status.upper())
        if target:
            where_clauses.append("(target LIKE ? OR normalized_url LIKE ?)")
            params.extend([f"%{target}%", f"%{target}%"])

        where_stmt = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
        query = f"""
            SELECT * FROM assessments
            {where_stmt}
            ORDER BY created_at DESC
            LIMIT ? OFFSET ?;
        """
        params.extend([limit, offset])

        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, tuple(params))
                results = []
                for row in cursor.fetchall():
                    item = dict(row)
                    if item.get("options_json"):
                        try:
                            item["options"] = json.loads(item["options_json"])
                        except Exception:
                            item["options"] = {}
                    results.append(self._enrich_assessment_record(item))
                return results
        except Exception as e:
            logger.error(f"Failed to list assessments: {e}")
            raise DatabaseError(f"Failed to list assessments: {e}") from e

    def delete_assessment(self, assessment_id: str) -> bool:
        """Delete an assessment and all associated findings and telemetry via cascade."""
        query = "DELETE FROM assessments WHERE id = ?;"
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, (assessment_id,))
                return cursor.rowcount > 0
        except Exception as e:
            logger.error(f"Failed to delete assessment {assessment_id}: {e}")
            raise DatabaseError(f"Delete assessment failed: {e}") from e

    def recover_stale_assessments(self, stale_after_seconds: int = 90) -> int:
        """Mark PENDING/RUNNING assessments as FAILED when their worker is gone.

        An assessment whose record has not been updated for ``stale_after_seconds`` is
        considered orphaned (for example after the Flask application was restarted,
        a worker thread crashed, or the process was killed mid-scan). Leaving it in
        PENDING/RUNNING would make the UI poll forever, so it is transitioned to FAILED
        with a readable error message and a completed_at timestamp.
        """
        from datetime import timedelta

        now_iso = datetime.now(timezone.utc).isoformat()
        cutoff = (datetime.now(timezone.utc) - timedelta(seconds=max(30, int(stale_after_seconds)))).isoformat()
        query = """
            UPDATE assessments
            SET status = 'FAILED',
                assessment_status = 'STALE',
                current_module = 'Scan worker interrupted',
                error_message = COALESCE(
                    error_message,
                    'The scan worker was interrupted before it could finish (application restart or crash detected). Launch the scan again to retry.'
                ),
                completed_at = COALESCE(completed_at, ?),
                end_time = COALESCE(end_time, ?),
                updated_at = ?
            WHERE status IN ('PENDING', 'RUNNING')
              AND COALESCE(updated_at, start_time, created_at) <= ?;
        """
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, (now_iso, now_iso, now_iso, cutoff))
                count = cursor.rowcount
            if count:
                logger.warning(
                    f"Recovered {count} stale assessment(s) stuck in PENDING/RUNNING -> FAILED "
                    f"(no updates for >{max(30, int(stale_after_seconds))}s)."
                )
            return count
        except Exception as e:
            logger.error(f"Stale assessment recovery failed: {e}")
            return 0

    # -------------------------------------------------------------
    # Findings CRUD
    # -------------------------------------------------------------
    def save_finding(self, assessment_id: str, finding: Dict[str, Any]) -> int:
        """Persist a single finding associated with an assessment and return its integer ID."""
        now = datetime.now(timezone.utc).isoformat()
        sources = finding.get("source_modules", [])
        src_json = json.dumps(sources if isinstance(sources, list) else [sources])
        target_str = str(finding.get("target") or "target")

        query = """
            INSERT INTO findings (
                assessment_id, finding_id, title, severity, finding_type, classification,
                category, description, evidence, impact, recommendation,
                owasp, owasp_id, owasp_name, owasp_version, url_checked, confidence_level,
                false_positive_notes, wstg_id, cwe, cve, cpe, cvss, cvss_vector, epss_score, epss_percentile,
                cisa_kev, security_control, confidence, status, verification_status,
                scope, validated, remediation_effort, remediation_status, remediation_notes,
                target, affected_component, fingerprint, source_modules_json,
                first_seen, last_seen, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """
        params = (
            assessment_id,
            finding.get("finding_id") or str(uuid.uuid4()),
            finding.get("title", "Untitled Finding"),
            finding.get("severity", "INFO").upper(),
            finding.get("finding_type", "VULNERABILITY").upper(),
            finding.get("classification", finding.get("finding_type", "VULNERABILITY")).upper(),
            finding.get("category", "General"),
            redact_sensitive_data(finding.get("description", "")),
            redact_sensitive_data(finding.get("evidence", "")),
            redact_sensitive_data(finding.get("impact", "")),
            redact_sensitive_data(finding.get("recommendation", "")),
            finding.get("owasp"),
            finding.get("owasp_id"),
            finding.get("owasp_name"),
            finding.get("owasp_version", "2025"),
            redact_sensitive_data(finding.get("url_checked") or target_str),
            finding.get("confidence_level", "Informational" if not finding.get("evidence") else "Likely"),
            finding.get("false_positive_notes", ""),
            finding.get("wstg_id"),
            finding.get("cwe"),
            finding.get("cve"),
            finding.get("cpe"),
            finding.get("cvss"),
            finding.get("cvss_vector"),
            finding.get("epss_score"),
            finding.get("epss_percentile"),
            1 if finding.get("cisa_kev") else 0,
            finding.get("security_control"),
            finding.get("confidence", "HIGH").upper(),
            finding.get("status", "CONFIRMED").upper(),
            finding.get("verification_status", finding.get("status", "CONFIRMED")).upper(),
            finding.get("scope", "TARGET_DOMAIN").upper(),
            1 if finding.get("validated", True) else 0,
            finding.get("remediation_effort", "LOW"),
            finding.get("remediation_status", "OPEN").upper(),
            finding.get("remediation_notes"),
            redact_sensitive_data(target_str),
            finding.get("affected_component", ""),
            finding.get("fingerprint"),
            src_json,
            finding.get("first_seen", now),
            finding.get("last_seen", now),
            finding.get("timestamp", now),
        )
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, params)
                last_id = cursor.lastrowid
                fp = finding.get("fingerprint")
                if fp:
                    rem_query = """
                        INSERT INTO remediation (
                            finding_fingerprint, title, target, severity, category,
                            status, created_at, updated_at
                        ) VALUES (?, ?, ?, ?, ?, 'OPEN', ?, ?)
                        ON CONFLICT(finding_fingerprint) DO UPDATE SET
                            updated_at = excluded.updated_at,
                            severity = excluded.severity;
                    """
                    conn.execute(
                        rem_query,
                        (
                            fp,
                            finding.get("title", "Untitled"),
                            target_str,
                            finding.get("severity", "INFO").upper(),
                            finding.get("category", "General"),
                            now,
                            now,
                        ),
                    )
                return last_id
        except Exception as e:
            logger.error(f"Failed to save finding for assessment {assessment_id}: {e}")
            raise DatabaseError(f"Save finding failed: {e}") from e

    def save_findings_batch(
        self,
        assessment_id: str,
        findings: List[Dict[str, Any]],
    ) -> int:
        """Save a batch of findings and update the central remediation tracking index."""
        if not findings:
            return 0

        inserted_count = 0
        now = datetime.now(timezone.utc).isoformat()
        query = """
            INSERT INTO findings (
                assessment_id, finding_id, title, severity, finding_type, classification,
                category, description, evidence, impact, recommendation,
                owasp, owasp_id, owasp_name, owasp_version, url_checked, confidence_level,
                false_positive_notes, wstg_id, cwe, cve, cpe, cvss, cvss_vector, epss_score, epss_percentile,
                cisa_kev, security_control, confidence, status, verification_status,
                scope, validated, remediation_effort, remediation_status, remediation_notes,
                target, affected_component, fingerprint, source_modules_json,
                first_seen, last_seen, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """

        try:
            with db_session(self._resolved_db_path) as conn:
                for f in findings:
                    sources = f.get("source_modules", [])
                    src_json = json.dumps(sources if isinstance(sources, list) else [sources])
                    target_str = str(f.get("target") or "target")
                    conn.execute(
                        query,
                        (
                            assessment_id,
                            f.get("finding_id") or str(uuid.uuid4()),
                            f.get("title", "Untitled Finding"),
                            f.get("severity", "INFO").upper(),
                            f.get("finding_type", "VULNERABILITY").upper(),
                            f.get("classification", f.get("finding_type", "VULNERABILITY")).upper(),
                            f.get("category", "General"),
                            redact_sensitive_data(f.get("description", "")),
                            redact_sensitive_data(f.get("evidence", "")),
                            redact_sensitive_data(f.get("impact", "")),
                            redact_sensitive_data(f.get("recommendation", "")),
                            f.get("owasp"),
                            f.get("owasp_id"),
                            f.get("owasp_name"),
                            f.get("owasp_version", "2025"),
                            redact_sensitive_data(f.get("url_checked") or target_str),
                            f.get("confidence_level", "Informational" if not f.get("evidence") else "Likely"),
                            f.get("false_positive_notes", ""),
                            f.get("wstg_id"),
                            f.get("cwe"),
                            f.get("cve"),
                            f.get("cpe"),
                            f.get("cvss"),
                            f.get("cvss_vector"),
                            f.get("epss_score"),
                            f.get("epss_percentile"),
                            1 if f.get("cisa_kev") else 0,
                            f.get("security_control"),
                            f.get("confidence", "HIGH").upper(),
                            f.get("status", "CONFIRMED").upper(),
                            f.get("verification_status", f.get("status", "CONFIRMED")).upper(),
                            f.get("scope", "TARGET_DOMAIN").upper(),
                            1 if f.get("validated", True) else 0,
                            f.get("remediation_effort", "LOW"),
                            f.get("remediation_status", "OPEN").upper(),
                            f.get("remediation_notes"),
                            redact_sensitive_data(target_str),
                            f.get("affected_component", ""),
                            f.get("fingerprint"),
                            src_json,
                            f.get("first_seen", now),
                            f.get("last_seen", now),
                            f.get("timestamp", now),
                        ),
                    )
                    inserted_count += 1

                    # Auto-upsert into central remediation table
                    fp = f.get("fingerprint")
                    if fp:
                        rem_query = """
                            INSERT INTO remediation (
                                finding_fingerprint, title, target, severity, category,
                                status, created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, 'OPEN', ?, ?)
                            ON CONFLICT(finding_fingerprint) DO UPDATE SET
                                updated_at = excluded.updated_at,
                                severity = excluded.severity;
                        """
                        conn.execute(
                            rem_query,
                            (
                                fp,
                                f.get("title", "Untitled"),
                                target_str,
                                f.get("severity", "INFO").upper(),
                                f.get("category", "General"),
                                now,
                                now,
                            ),
                        )

            return inserted_count
        except Exception as e:
            logger.error(f"Batch finding insert failed for {assessment_id}: {e}")
            raise DatabaseError(f"Batch finding insert failed: {e}") from e

    def get_findings(
        self,
        assessment_id: str,
        severity: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve all findings for a given assessment with parsed metadata."""
        params: List[Any] = [assessment_id]
        where_clause = "WHERE f.assessment_id = ?"
        if severity:
            where_clause += " AND f.severity = ?"
            params.append(severity.upper())

        query = f"""
            SELECT f.*, r.decision AS human_review_decision,
                   r.reviewer AS human_review_reviewer, r.note AS human_review_note,
                   r.updated_at AS human_reviewed_at
            FROM findings AS f
            JOIN assessments AS a ON a.id = f.assessment_id
            LEFT JOIN finding_reviews AS r
              ON r.target = a.normalized_url AND r.fingerprint = f.fingerprint
            {where_clause}
            ORDER BY
                CASE f.severity
                    WHEN 'CRITICAL' THEN 1
                    WHEN 'HIGH' THEN 2
                    WHEN 'MEDIUM' THEN 3
                    WHEN 'LOW' THEN 4
                    WHEN 'INFO' THEN 5
                    ELSE 6
                END,
                id ASC;
        """
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, tuple(params))
                results = []
                for row in cursor.fetchall():
                    item = dict(row)
                    if item.get("source_modules_json"):
                        try:
                            item["source_modules"] = json.loads(item["source_modules_json"])
                        except Exception:
                            item["source_modules"] = []
                    else:
                        item["source_modules"] = []
                    item["reviewed_by_human"] = bool(item.get("human_review_decision"))
                    results.append(item)
                return results
        except Exception as e:
            logger.error(f"Failed to get findings for {assessment_id}: {e}")
            raise DatabaseError(f"Get findings failed: {e}") from e

    def save_finding_review(
        self,
        target: str,
        fingerprint: str,
        decision: str,
        reviewer: str,
        note: str,
    ) -> None:
        """Store a human disposition for one target/fingerprint pair."""
        from modules.target_validator import normalize_target

        normalized_target = normalize_target(target)
        normalized_decision = str(decision or "").strip().upper().replace(" ", "_")
        if normalized_decision not in {"FALSE_POSITIVE", "ACCEPTED_RISK"}:
            raise ValueError("Decision must be FALSE_POSITIVE or ACCEPTED_RISK.")
        if not str(fingerprint or "").strip():
            raise ValueError("A finding fingerprint is required.")
        if not str(reviewer or "").strip() or not str(note or "").strip():
            raise ValueError("Reviewer name and review note are required.")

        now = datetime.now(timezone.utc).isoformat()
        query = """
            INSERT INTO finding_reviews (
                target, fingerprint, decision, reviewer, note, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(target, fingerprint) DO UPDATE SET
                decision = excluded.decision,
                reviewer = excluded.reviewer,
                note = excluded.note,
                updated_at = excluded.updated_at;
        """
        try:
            with db_session(self._resolved_db_path) as conn:
                conn.execute(
                    query,
                    (
                        normalized_target,
                        str(fingerprint).strip(),
                        normalized_decision,
                        redact_sensitive_data(str(reviewer).strip()),
                        redact_sensitive_data(str(note).strip()),
                        now,
                        now,
                    ),
                )
        except Exception as e:
            logger.error("Failed to save finding review for %s: %s", fingerprint, e)
            raise DatabaseError(f"Save finding review failed: {e}") from e

    def apply_finding_reviews(
        self,
        findings: List[Dict[str, Any]],
        target: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Attach target-scoped human dispositions to findings before scoring."""
        if not findings:
            return []
        from modules.target_validator import normalize_target

        target_by_fingerprint = {}
        for finding in findings:
            fingerprint = finding.get("fingerprint")
            finding_target = finding.get("target") or target
            if fingerprint and finding_target:
                normalized = normalize_target(str(finding_target))
                target_by_fingerprint.setdefault(normalized, []).append(str(fingerprint))

        review_map = {}
        try:
            with db_session(self._resolved_db_path) as conn:
                for normalized_target, fingerprints in target_by_fingerprint.items():
                    placeholders = ",".join("?" for _ in fingerprints)
                    rows = conn.execute(
                        f"""SELECT fingerprint, decision, reviewer, note, updated_at
                            FROM finding_reviews
                            WHERE target = ? AND fingerprint IN ({placeholders})""",
                        (normalized_target, *fingerprints),
                    ).fetchall()
                    for row in rows:
                        review_map[(normalized_target, row["fingerprint"])] = dict(row)
        except Exception as e:
            logger.error("Failed to attach human finding reviews: %s", e)
            raise DatabaseError(f"Attach finding reviews failed: {e}") from e

        reviewed = []
        for finding in findings:
            item = dict(finding)
            fingerprint = item.get("fingerprint")
            finding_target = item.get("target") or target
            if fingerprint and finding_target:
                normalized = normalize_target(str(finding_target))
                review = review_map.get((normalized, str(fingerprint)))
                if review:
                    item.update({
                        "human_review_decision": review["decision"],
                        "human_review_reviewer": review["reviewer"],
                        "human_review_note": review["note"],
                        "human_reviewed_at": review["updated_at"],
                        "reviewed_by_human": True,
                    })
            reviewed.append(item)
        return reviewed

    def list_all_findings(
        self,
        limit: int = 100,
        offset: int = 0,
        severity: Optional[str] = None,
        category: Optional[str] = None,
        search: Optional[str] = None,
        owasp_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """List findings across all assessments for global catalog views."""
        params: List[Any] = []
        where_clauses = []
        if severity:
            where_clauses.append("severity = ?")
            params.append(severity.upper())
        if category:
            where_clauses.append("category = ?")
            params.append(category)
        if owasp_id:
            where_clauses.append("owasp_id = ?")
            params.append(owasp_id)
        if search:
            where_clauses.append("(title LIKE ? OR description LIKE ? OR target LIKE ?)")
            params.extend([f"%{search}%", f"%{search}%", f"%{search}%"])

        where_stmt = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
        query = f"""
            SELECT * FROM findings
            {where_stmt}
            ORDER BY
                CASE severity
                    WHEN 'CRITICAL' THEN 1
                    WHEN 'HIGH' THEN 2
                    WHEN 'MEDIUM' THEN 3
                    WHEN 'LOW' THEN 4
                    WHEN 'INFO' THEN 5
                    ELSE 6
                END,
                created_at DESC
            LIMIT ? OFFSET ?;
        """
        params.extend([limit, offset])
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, tuple(params))
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to list all findings: {e}")
            raise DatabaseError(f"List all findings failed: {e}") from e

    # -------------------------------------------------------------
    # Module Execution Logs
    # -------------------------------------------------------------
    def save_module_result(
        self,
        assessment_id: str,
        module_name: str,
        status: str,
        duration_seconds: float,
        data: Optional[Dict[str, Any]] = None,
        errors: Optional[List[str]] = None,
        warnings: Optional[List[str]] = None,
    ) -> int:
        """Persist execution trace of an assessment module."""
        now = datetime.now(timezone.utc).isoformat()
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.cursor()
                cursor.execute("PRAGMA table_info(assessment_modules);")
                cols = [row[1] for row in cursor.fetchall()]

                if "warnings_json" in cols:
                    query = """
                        INSERT INTO assessment_modules (
                            assessment_id, module_name, status, duration_seconds,
                            data_json, errors_json, warnings_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                    """
                    params = (
                        assessment_id,
                        module_name,
                        status.upper(),
                        duration_seconds,
                        safe_json_dumps(data or {}),
                        safe_json_dumps(errors or []),
                        safe_json_dumps(warnings or []),
                        now,
                    )
                else:
                    query = """
                        INSERT INTO assessment_modules (
                            assessment_id, module_name, status, duration_seconds,
                            data_json, errors_json, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?);
                    """
                    params = (
                        assessment_id,
                        module_name,
                        status.upper(),
                        duration_seconds,
                        safe_json_dumps(data or {}),
                        safe_json_dumps(errors or []),
                        now,
                    )

                cursor = conn.execute(query, params)
                return cursor.lastrowid
        except Exception as e:
            logger.error(f"Failed to save module result for {module_name}: {e}")
            raise DatabaseError(f"Save module result failed: {e}") from e

    def get_module_results(self, assessment_id: str) -> List[Dict[str, Any]]:
        """Retrieve all module execution logs for an assessment."""
        query = """
            SELECT * FROM assessment_modules
            WHERE assessment_id = ?
            ORDER BY id ASC;
        """
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, (assessment_id,))
                rows = cursor.fetchall()
                results = []
                for row in rows:
                    item = dict(row)
                    if item.get("data_json"):
                        try:
                            item["data"] = json.loads(item["data_json"])
                        except Exception:
                            item["data"] = {}
                    if item.get("errors_json"):
                        try:
                            item["errors"] = json.loads(item["errors_json"])
                        except Exception:
                            item["errors"] = []
                    if item.get("warnings_json"):
                        try:
                            item["warnings"] = json.loads(item["warnings_json"])
                        except Exception:
                            item["warnings"] = []
                    if not isinstance(item.get("data"), dict):
                        item["data"] = {}
                    for field_name in ("errors", "warnings"):
                        field_value = item.get(field_name) or []
                        if isinstance(field_value, str):
                            field_value = [field_value]
                        item[field_name] = field_value if isinstance(field_value, list) else []
                    status = str(item.get("status", "")).upper().replace("_", " ").strip()
                    if status == "FAILED":
                        status = "ERROR"
                    elif status in ("TIMEOUT", "TIMEDOUT"):
                        status = "TIMED OUT"
                    elif status == "WARNING":
                        status = "SUCCESS"
                    elif status == "SKIPPED" or status.startswith("NOT RUN "):
                        status = "NOT RUN"
                    elif status in ("NOT APPLICABLE", "N/A"):
                        status = "NOT APPLICABLE"
                    item["status"] = status
                    if status in ("ERROR", "TIMED OUT", "NOT RUN", "NOT APPLICABLE"):
                        notes = item["errors"] or item["warnings"]
                        if not notes and item["data"].get("reason"):
                            notes = [str(item["data"]["reason"])]
                        if not notes:
                            notes = ["No execution reason recorded (legacy result)."]
                        if status == "NOT APPLICABLE":
                            item["warnings"] = notes
                        else:
                            item["errors"] = notes
                    results.append(item)
                order = {name: index for index, name in enumerate(MODULE_ORDER)}
                results.sort(key=lambda item: order.get(str(item.get("module_name", "")), len(order)))
                return results
        except Exception as e:
            logger.error(f"Failed to get module results for {assessment_id}: {e}")
            raise DatabaseError(f"Get module results failed: {e}") from e

    # -------------------------------------------------------------
    # Attack Surface Management
    # -------------------------------------------------------------
    def save_attack_surface(self, assessment_id: str, attack_surface_data: Dict[str, Any]) -> int:
        """Persist or update the attack surface inventory for an assessment."""
        now = datetime.now(timezone.utc).isoformat()
        target = attack_surface_data.get("target", "")
        query = """
            INSERT INTO attack_surface (
                assessment_id, target, domains_json, subdomains_json, ips_json,
                ports_json, services_json, technologies_json, apis_json,
                endpoints_json, total_nodes, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(assessment_id) DO UPDATE SET
                domains_json = excluded.domains_json,
                subdomains_json = excluded.subdomains_json,
                ips_json = excluded.ips_json,
                ports_json = excluded.ports_json,
                services_json = excluded.services_json,
                technologies_json = excluded.technologies_json,
                apis_json = excluded.apis_json,
                endpoints_json = excluded.endpoints_json,
                total_nodes = excluded.total_nodes;
        """
        params = (
            assessment_id,
            target,
            json.dumps(attack_surface_data.get("domains", [])),
            json.dumps(attack_surface_data.get("subdomains", [])),
            json.dumps(attack_surface_data.get("ip_addresses", [])),
            json.dumps(attack_surface_data.get("open_ports", [])),
            json.dumps(attack_surface_data.get("services", [])),
            json.dumps(attack_surface_data.get("technologies", [])),
            json.dumps(attack_surface_data.get("apis", [])),
            json.dumps(attack_surface_data.get("endpoints", [])),
            attack_surface_data.get("total_nodes", 0),
            now,
        )
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, params)
                return cursor.lastrowid
        except Exception as e:
            logger.error(f"Failed to save attack surface for {assessment_id}: {e}")
            raise DatabaseError(f"Save attack surface failed: {e}") from e

    def get_attack_surface(self, assessment_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve the attack surface mapping for an assessment."""
        query = "SELECT * FROM attack_surface WHERE assessment_id = ?;"
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, (assessment_id,))
                row = cursor.fetchone()
                if not row:
                    return None
                data = dict(row)
                data["domains"] = json.loads(data.get("domains_json") or "[]")
                data["subdomains"] = json.loads(data.get("subdomains_json") or "[]")
                data["ip_addresses"] = json.loads(data.get("ips_json") or "[]")
                data["ips"] = data["ip_addresses"]
                data["open_ports"] = json.loads(data.get("ports_json") or "[]")
                data["ports"] = data["open_ports"]
                data["services"] = json.loads(data.get("services_json") or "[]")
                data["technologies"] = json.loads(data.get("technologies_json") or "[]")
                data["apis"] = json.loads(data.get("apis_json") or "[]")
                data["endpoints"] = json.loads(data.get("endpoints_json") or "[]")
                return data
        except Exception as e:
            logger.error(f"Failed to get attack surface for {assessment_id}: {e}")
            raise DatabaseError(f"Get attack surface failed: {e}") from e

    # -------------------------------------------------------------
    # Remediation Tracking
    # -------------------------------------------------------------
    def list_remediation_items(
        self,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        """List active remediation records across findings."""
        params: List[Any] = []
        where_clause = ""
        if status:
            where_clause = "WHERE status = ?"
            params.append(status.upper())

        query = f"""
            SELECT * FROM remediation
            {where_clause}
            ORDER BY
                CASE status
                    WHEN 'OPEN' THEN 1
                    WHEN 'IN_PROGRESS' THEN 2
                    WHEN 'RETEST_REQUIRED' THEN 3
                    WHEN 'ACKNOWLEDGED' THEN 4
                    WHEN 'ACCEPTED_RISK' THEN 5
                    WHEN 'RESOLVED' THEN 6
                    ELSE 7
                END,
                updated_at DESC
            LIMIT ? OFFSET ?;
        """
        params.extend([limit, offset])
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, tuple(params))
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to list remediation items: {e}")
            raise DatabaseError(f"List remediation failed: {e}") from e

    def update_remediation_status(
        self,
        finding_fingerprint: str,
        status: str,
        owner: Optional[str] = None,
        notes: Optional[str] = None,
        retest_result: Optional[str] = None,
    ) -> bool:
        """Update remediation lifecycle state and resolve timestamp."""
        now = datetime.now(timezone.utc).isoformat()
        resolved_at = now if status.upper() == "RESOLVED" else None

        query = """
            UPDATE remediation
            SET status = ?, assigned_owner = COALESCE(?, assigned_owner),
                notes = COALESCE(?, notes), retest_result = COALESCE(?, retest_result),
                resolved_at = COALESCE(?, resolved_at), updated_at = ?
            WHERE finding_fingerprint = ?;
        """
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(
                    query,
                    (status.upper(), owner, notes, retest_result, resolved_at, now, finding_fingerprint),
                )
                # Synchronize status in findings table
                conn.execute(
                    "UPDATE findings SET remediation_status = ?, remediation_notes = COALESCE(?, remediation_notes) WHERE fingerprint = ?;",
                    (status.upper(), notes, finding_fingerprint),
                )
                return cursor.rowcount > 0
        except Exception as e:
            logger.error(f"Failed to update remediation for {finding_fingerprint}: {e}")
            raise DatabaseError(f"Update remediation failed: {e}") from e

    # -------------------------------------------------------------
    # Monitoring Schedules
    # -------------------------------------------------------------
    def create_monitoring_schedule(
        self,
        target: str,
        interval_minutes: int = 1440,
        options: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Create a recurring monitoring schedule."""
        sched_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        query = """
            INSERT INTO monitoring_schedules (
                id, target, interval_minutes, options_json, status, created_at
            ) VALUES (?, ?, ?, ?, 'ACTIVE', ?);
        """
        try:
            with db_session(self._resolved_db_path) as conn:
                conn.execute(query, (sched_id, target, interval_minutes, json.dumps(options or {}), now))
            return sched_id
        except Exception as e:
            logger.error(f"Failed to create monitoring schedule: {e}")
            raise DatabaseError(f"Create monitoring schedule failed: {e}") from e

    def list_monitoring_schedules(self) -> List[Dict[str, Any]]:
        """List all active and configured monitoring schedules."""
        query = "SELECT * FROM monitoring_schedules ORDER BY created_at DESC;"
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query)
                results = []
                for row in cursor.fetchall():
                    item = dict(row)
                    try:
                        item["options"] = json.loads(item.get("options_json") or "{}")
                    except Exception:
                        item["options"] = {}
                    results.append(item)
                return results
        except Exception as e:
            logger.error(f"Failed to list monitoring schedules: {e}")
            raise DatabaseError(f"List monitoring schedules failed: {e}") from e

    # -------------------------------------------------------------
    # Client & Project Management
    # -------------------------------------------------------------
    def create_client(
        self,
        name: str,
        organization: str,
        contact_email: Optional[str] = None,
        notes: Optional[str] = None,
        client_id: Optional[str] = None,
    ) -> str:
        """Create a client entity record."""
        cid = client_id or f"CLIENT-{uuid.uuid4().hex[:8].upper()}"
        now = datetime.now(timezone.utc).isoformat()
        query = """
            INSERT INTO clients (id, organization, name, contact_email, notes, created_at)
            VALUES (?, ?, ?, ?, ?, ?);
        """
        try:
            with db_session(self._resolved_db_path) as conn:
                conn.execute(query, (cid, organization, name, contact_email, notes, now))
            return cid
        except Exception as e:
            logger.error(f"Failed to create client {cid}: {e}")
            raise DatabaseError(f"Create client failed: {e}") from e

    def list_clients(self) -> List[Dict[str, Any]]:
        """List all client records."""
        query = "SELECT * FROM clients ORDER BY created_at DESC;"
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query)
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to list clients: {e}")
            raise DatabaseError(f"List clients failed: {e}") from e

    def get_client(self, client_id: str) -> Optional[Dict[str, Any]]:
        """Get a single client by ID."""
        query = "SELECT * FROM clients WHERE id = ?;"
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, (client_id,))
                row = cursor.fetchone()
                return dict(row) if row else None
        except Exception as e:
            logger.error(f"Failed to get client {client_id}: {e}")
            raise DatabaseError(f"Get client failed: {e}") from e

    def create_project(
        self,
        client_id: str,
        name: str,
        description: Optional[str] = None,
        project_id: Optional[str] = None,
    ) -> str:
        """Create a project under a client."""
        pid = project_id or f"PROJ-{uuid.uuid4().hex[:8].upper()}"
        now = datetime.now(timezone.utc).isoformat()
        query = """
            INSERT INTO projects (id, client_id, name, description, status, created_at)
            VALUES (?, ?, ?, ?, 'ACTIVE', ?);
        """
        try:
            with db_session(self._resolved_db_path) as conn:
                conn.execute(query, (pid, client_id, name, description, now))
            return pid
        except Exception as e:
            logger.error(f"Failed to create project {pid}: {e}")
            raise DatabaseError(f"Create project failed: {e}") from e

    def list_projects(self, client_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """List all project records, optionally filtered by client."""
        if client_id:
            query = "SELECT * FROM projects WHERE client_id = ? ORDER BY created_at DESC;"
            params = (client_id,)
        else:
            query = "SELECT * FROM projects ORDER BY created_at DESC;"
            params = ()
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, params)
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to list projects: {e}")
            raise DatabaseError(f"List projects failed: {e}") from e

    def get_project(self, project_id: str) -> Optional[Dict[str, Any]]:
        """Get a single project by ID."""
        query = "SELECT * FROM projects WHERE id = ?;"
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, (project_id,))
                row = cursor.fetchone()
                return dict(row) if row else None
        except Exception as e:
            logger.error(f"Failed to get project {project_id}: {e}")
            raise DatabaseError(f"Get project failed: {e}") from e

    # -------------------------------------------------------------
    # Target Authorization Management
    # -------------------------------------------------------------
    def create_authorization(
        self,
        target: str,
        authorized_by: str,
        scope: str = "TARGET_DOMAIN",
        client_id: Optional[str] = None,
        project_id: Optional[str] = None,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        allowed_ports: Optional[str] = None,
        notes: Optional[str] = None,
        status: str = "AUTHORIZED",
    ) -> str:
        """Register a formal target assessment authorization."""
        auth_id = f"AUTH-{uuid.uuid4().hex[:8].upper()}"
        now = datetime.now(timezone.utc).isoformat()
        query = """
            INSERT INTO authorizations (
                id, target, scope, authorized_by, status, client_id, project_id,
                start_date, end_date, allowed_ports, notes, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """
        try:
            with db_session(self._resolved_db_path) as conn:
                conn.execute(
                    query,
                    (auth_id, target, scope, authorized_by, status, client_id, project_id,
                     start_date, end_date, allowed_ports, notes, now),
                )
            logger.info(f"Target authorization created: {auth_id} for {target} by {authorized_by}")
            return auth_id
        except Exception as e:
            logger.error(f"Failed to create authorization: {e}")
            raise DatabaseError(f"Create authorization failed: {e}") from e

    def get_authorization(self, auth_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve an authorization record by ID."""
        query = "SELECT * FROM authorizations WHERE id = ?;"
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, (auth_id,))
                row = cursor.fetchone()
                return dict(row) if row else None
        except Exception as e:
            logger.error(f"Failed to get authorization {auth_id}: {e}")
            raise DatabaseError(f"Get authorization failed: {e}") from e

    def get_active_authorization_for_target(self, hostname: str) -> Optional[Dict[str, Any]]:
        """Find the active non-expired authorization for a target hostname or parent domain."""
        query = """
            SELECT * FROM authorizations
            WHERE status = 'AUTHORIZED'
            ORDER BY created_at DESC;
        """
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query)
                for row in cursor.fetchall():
                    item = dict(row)
                    from core.scope import is_in_target_scope
                    if is_in_target_scope(hostname, item["target"]):
                        return item
                return None
        except Exception as e:
            logger.debug(f"Target authorization lookup error: {e}")
            return None

    def list_authorizations(self) -> List[Dict[str, Any]]:
        """List all authorization records."""
        query = "SELECT * FROM authorizations ORDER BY created_at DESC;"
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query)
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to list authorizations: {e}")
            raise DatabaseError(f"List authorizations failed: {e}") from e

    def revoke_authorization(self, auth_id: str) -> bool:
        """Revoke an active authorization."""
        query = "UPDATE authorizations SET status = 'REVOKED' WHERE id = ?;"
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, (auth_id,))
                return cursor.rowcount > 0
        except Exception as e:
            logger.error(f"Failed to revoke authorization {auth_id}: {e}")
            raise DatabaseError(f"Revoke authorization failed: {e}") from e

    # -------------------------------------------------------------
    # Retest Verification
    # -------------------------------------------------------------
    def create_retest(
        self,
        finding_fingerprint: str,
        assessment_id: str,
        status: str,
        previous_evidence: str,
        new_evidence: str,
        notes: Optional[str] = None,
    ) -> str:
        """Record a retest verification entry for a remediated finding."""
        retest_id = f"RETEST-{uuid.uuid4().hex[:8].upper()}"
        now = datetime.now(timezone.utc).isoformat()
        query = """
            INSERT INTO retests (
                id, finding_fingerprint, assessment_id, retest_date, status,
                previous_evidence, new_evidence, notes, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
        """
        try:
            with db_session(self._resolved_db_path) as conn:
                conn.execute(
                    query,
                    (retest_id, finding_fingerprint, assessment_id, now, status,
                     previous_evidence, new_evidence, notes, now),
                )
                # Update remediation status if verified
                if status.upper() in ("RESOLVED", "FIXED", "VERIFIED"):
                    conn.execute(
                        "UPDATE remediation SET status = 'VERIFIED', resolved_at = ? WHERE finding_fingerprint = ?;",
                        (now, finding_fingerprint),
                    )
            return retest_id
        except Exception as e:
            logger.error(f"Failed to record retest {retest_id}: {e}")
            raise DatabaseError(f"Create retest failed: {e}") from e

    def get_retests_for_finding(self, finding_fingerprint: str) -> List[Dict[str, Any]]:
        """Retrieve retest history for a finding fingerprint."""
        query = "SELECT * FROM retests WHERE finding_fingerprint = ? ORDER BY created_at DESC;"
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, (finding_fingerprint,))
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to get retests for {finding_fingerprint}: {e}")
            raise DatabaseError(f"Get retests failed: {e}") from e

    # -------------------------------------------------------------
    # Security Audit Logging
    # -------------------------------------------------------------
    def log_audit_event(
        self,
        event_type: str,
        message: str,
        level: str = "INFO",
        actor: str = "SYSTEM",
        assessment_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> int:
        """Record a security audit log event without credentials."""
        now = datetime.now(timezone.utc).isoformat()
        details_json = safe_json_dumps(details or {}) if details else None
        message = redact_sensitive_data(message)
        actor = redact_sensitive_data(actor)
        query = """
            INSERT INTO audit_logs (assessment_id, timestamp, level, module, message, actor, details_json)
            VALUES (?, ?, ?, ?, ?, ?, ?);
        """
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(
                    query,
                    (assessment_id, now, level.upper(), event_type, message, actor, details_json),
                )
                return cursor.lastrowid or 0
        except Exception as e:
            logger.debug(f"Audit log writing skipped: {e}")
            return 0

    def list_audit_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Retrieve recent security audit logs."""
        query = "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?;"
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query, (limit,))
                return [dict(row) for row in cursor.fetchall()]
        except Exception:
            # Fallback if created_at vs id
            try:
                with db_session(self._resolved_db_path) as conn:
                    cursor = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?;", (limit,))
                    return [dict(row) for row in cursor.fetchall()]
            except Exception as e:
                logger.debug(f"Audit logs query failed: {e}")
                return []

    # -------------------------------------------------------------
    # System Metrics & Stats
    # -------------------------------------------------------------
    def get_system_stats(self) -> Dict[str, Any]:
        """Aggregate global statistics for dashboard metrics."""
        core_placeholders = ", ".join("?" for _ in CORE_MODULES)
        query_assessments = f"""
            SELECT
                COUNT(*) as total_scans,
                SUM(CASE WHEN status = 'COMPLETED' THEN 1 ELSE 0 END) as completed_scans,
                SUM(CASE WHEN status = 'RUNNING' THEN 1 ELSE 0 END) as running_scans,
                SUM(CASE WHEN status = 'FAILED' THEN 1 ELSE 0 END) as failed_scans,
                SUM(critical_count) as total_critical,
                SUM(high_count) as total_high,
                SUM(medium_count) as total_medium,
                SUM(low_count) as total_low,
                SUM(info_count) as total_info,
                SUM(total_findings) as total_findings,
                AVG(CASE
                    WHEN status = 'COMPLETED'
                        AND assessment_status = 'COMPLETE'
                        AND assessment_coverage >= 60
                        AND (
                            security_score != 100
                            OR (
                                assessment_coverage >= 80
                                AND (
                                    SELECT COUNT(DISTINCT module_name)
                                    FROM assessment_modules
                                    WHERE assessment_id = assessments.id
                                        AND module_name IN ({core_placeholders})
                                        AND status = 'SUCCESS'
                                        AND COALESCE(errors_json, '[]') = '[]'
                                ) = {len(CORE_MODULES)}
                            )
                        )
                    THEN security_score ELSE NULL END) as avg_security_score,
                AVG(CASE WHEN status = 'COMPLETED' THEN assessment_coverage ELSE NULL END) as avg_assessment_coverage
            FROM assessments;
        """
        query_remediation = """
            SELECT
                COUNT(*) as total_remediation,
                SUM(CASE WHEN status = 'OPEN' THEN 1 ELSE 0 END) as open_remediation,
                SUM(CASE WHEN status = 'IN_PROGRESS' THEN 1 ELSE 0 END) as in_progress_remediation,
                SUM(CASE WHEN status IN ('RESOLVED', 'VERIFIED', 'FIXED') THEN 1 ELSE 0 END) as resolved_remediation,
                SUM(CASE WHEN status = 'RETEST_REQUIRED' THEN 1 ELSE 0 END) as retest_required
            FROM remediation;
        """
        try:
            with db_session(self._resolved_db_path) as conn:
                cursor = conn.execute(query_assessments, CORE_MODULES)
                stats = dict(cursor.fetchone() or {})

                cursor2 = conn.execute(query_remediation)
                rem_stats = dict(cursor2.fetchone() or {})

                avg_security = stats.get("avg_security_score")
                avg_coverage = stats.get("avg_assessment_coverage")

                return {
                    "total_scans": stats.get("total_scans") or 0,
                    "completed_scans": stats.get("completed_scans") or 0,
                    "running_scans": stats.get("running_scans") or 0,
                    "failed_scans": stats.get("failed_scans") or 0,
                    "total_critical": stats.get("total_critical") or 0,
                    "total_high": stats.get("total_high") or 0,
                    "total_medium": stats.get("total_medium") or 0,
                    "total_low": stats.get("total_low") or 0,
                    "total_info": stats.get("total_info") or 0,
                    "total_findings": stats.get("total_findings") or 0,
                    "avg_security_score": round(avg_security, 1) if avg_security is not None else None,
                    "avg_assessment_coverage": round(avg_coverage, 1) if avg_coverage is not None else 0.0,
                    "open_findings": rem_stats.get("open_remediation") or 0,
                    "in_progress_findings": rem_stats.get("in_progress_remediation") or 0,
                    "resolved_findings": rem_stats.get("resolved_remediation") or 0,
                    "retest_required": rem_stats.get("retest_required") or 0,
                }
        except Exception as e:
            logger.error(f"Failed to calculate system stats: {e}")
            return {
                "total_scans": 0,
                "completed_scans": 0,
                "running_scans": 0,
                "failed_scans": 0,
                "total_critical": 0,
                "total_high": 0,
                "total_medium": 0,
                "total_low": 0,
                "total_info": 0,
                "total_findings": 0,
                "avg_security_score": 0.0,
                "avg_assessment_coverage": 0.0,
                "open_findings": 0,
                "in_progress_findings": 0,
                "resolved_findings": 0,
                "retest_required": 0,
            }


# Global database manager instance
db_manager = DatabaseManager()

