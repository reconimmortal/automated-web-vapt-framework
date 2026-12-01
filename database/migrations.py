"""Safe database schema initialization and migrations for Web VAPT Framework."""

from __future__ import annotations

import sqlite3
from typing import List, Set
from database.models import CREATE_TABLES_SQL
from core.logging_config import get_logger
from core.finding_mapper import map_category_to_cwe
from core.owasp import OWASP_VERSION, map_finding_to_owasp
from core.redaction import redact_sensitive_data

logger = get_logger("database_migrations")


def apply_migrations(conn: sqlite3.Connection) -> None:
    """Execute table creations, column schema migrations, and performance indices safely."""
    # 1. Create base tables
    conn.executescript(CREATE_TABLES_SQL)

    # 2. Check and migrate `assessments` columns
    cursor = conn.cursor()
    cursor.execute("PRAGMA table_info(assessments);")
    existing_assessment_cols: Set[str] = {row[1] for row in cursor.fetchall()}

    assessment_migrations = [
        ("assessment_coverage", "REAL DEFAULT 0.0"),
        ("assessment_status", "TEXT DEFAULT 'PENDING'"),
        ("assessment_confidence", "TEXT"),
        ("assessment_warning", "TEXT"),
        ("authorization_id", "TEXT"),
        ("project_id", "TEXT"),
        ("scan_profile", "TEXT DEFAULT 'STANDARD'"),
        ("current_module", "TEXT"),
        ("error_message", "TEXT"),
        ("completed_at", "TEXT"),
        ("updated_at", "TEXT"),
    ]
    for col_name, col_def in assessment_migrations:
        if col_name not in existing_assessment_cols:
            try:
                conn.execute(f"ALTER TABLE assessments ADD COLUMN {col_name} {col_def};")
            except Exception:
                pass

    # 3. Check and migrate `findings` columns
    cursor.execute("PRAGMA table_info(findings);")
    existing_finding_cols: Set[str] = {row[1] for row in cursor.fetchall()}

    finding_migrations = [
        ("finding_id", "TEXT"),
        ("finding_type", "TEXT NOT NULL DEFAULT 'VULNERABILITY'"),
        ("classification", "TEXT NOT NULL DEFAULT 'VULNERABILITY'"),
        ("verification_status", "TEXT NOT NULL DEFAULT 'CONFIRMED'"),
        ("scope", "TEXT NOT NULL DEFAULT 'TARGET_DOMAIN'"),
        ("validated", "INTEGER NOT NULL DEFAULT 1"),
        ("remediation_effort", "TEXT DEFAULT 'LOW'"),
        ("remediation_status", "TEXT DEFAULT 'OPEN'"),
        ("remediation_notes", "TEXT"),
        ("target", "TEXT"),
        ("affected_component", "TEXT"),
        ("fingerprint", "TEXT"),
        ("wstg_id", "TEXT"),
        ("owasp_id", "TEXT"),
        ("owasp_name", "TEXT"),
        ("owasp_version", "TEXT"),
        ("url_checked", "TEXT"),
        ("confidence_level", "TEXT"),
        ("false_positive_notes", "TEXT"),
        ("cve", "TEXT"),
        ("cpe", "TEXT"),
        ("cvss_vector", "TEXT"),
        ("epss_score", "REAL"),
        ("epss_percentile", "REAL"),
        ("cisa_kev", "INTEGER DEFAULT 0"),
        ("security_control", "TEXT"),
        ("source_modules_json", "TEXT"),
        ("first_seen", "TEXT"),
        ("last_seen", "TEXT"),
    ]

    for col_name, col_def in finding_migrations:
        if col_name not in existing_finding_cols:
            try:
                conn.execute(f"ALTER TABLE findings ADD COLUMN {col_name} {col_def};")
                logger.debug(f"Migrated findings table: added column {col_name}")
            except Exception as e:
                logger.debug(f"Column {col_name} addition skipped or already present: {e}")

    cursor.execute(
        "SELECT id, title, category, target, evidence, confidence, confidence_level, "
        "false_positive_notes, owasp_id, owasp_name, owasp_version, cwe, severity, status "
        "FROM findings;"
    )
    for row in cursor.fetchall():
        finding_id, title, category, target, evidence, confidence, confidence_level, fp_notes, owasp_id, owasp_name, owasp_version, cwe, severity, status = row
        mapped_id, mapped_name = map_finding_to_owasp(f"{category or ''} {title or ''}")
        safe_evidence = redact_sensitive_data(evidence or "")
        safe_target = redact_sensitive_data(target or "")
        if not confidence_level:
            if not safe_evidence or str(severity).upper() == "INFO":
                confidence_level = "Informational"
            elif str(confidence).upper() == "HIGH" and str(status).upper() == "CONFIRMED":
                confidence_level = "Confirmed"
            else:
                confidence_level = "Likely"
        conn.execute(
            "UPDATE findings SET owasp = ?, owasp_id = ?, owasp_name = ?, owasp_version = ?, "
            "cwe = COALESCE(cwe, ?), url_checked = COALESCE(url_checked, ?), evidence = ?, "
            "confidence_level = ?, false_positive_notes = COALESCE(false_positive_notes, ?) WHERE id = ?;",
            (
                f"{mapped_id}:{OWASP_VERSION} {mapped_name}",
                mapped_id,
                mapped_name,
                OWASP_VERSION,
                map_category_to_cwe(f"{title or ''} {category or ''}"),
                safe_target,
                safe_evidence,
                confidence_level,
                "Automated heuristics may be affected by proxies, caching, shared hosting, or application-specific behavior; manually verify before reporting.",
                finding_id,
            ),
        )

    # 4. Check and migrate `assessment_modules` columns
    cursor.execute("PRAGMA table_info(assessment_modules);")
    existing_mod_cols: Set[str] = {row[1] for row in cursor.fetchall()}
    if "warnings_json" not in existing_mod_cols:
        try:
            conn.execute("ALTER TABLE assessment_modules ADD COLUMN warnings_json TEXT;")
        except Exception:
            pass

    # 5. Check and migrate `audit_logs` columns
    cursor.execute("PRAGMA table_info(audit_logs);")
    existing_audit_cols: Set[str] = {row[1] for row in cursor.fetchall()}
    if "actor" not in existing_audit_cols:
        try:
            conn.execute("ALTER TABLE audit_logs ADD COLUMN actor TEXT DEFAULT 'SYSTEM';")
        except Exception:
            pass
    if "details_json" not in existing_audit_cols:
        try:
            conn.execute("ALTER TABLE audit_logs ADD COLUMN details_json TEXT;")
        except Exception:
            pass

    # 5. Create indices safely
    indices_sql = """
    CREATE INDEX IF NOT EXISTS idx_findings_assessment ON findings(assessment_id);
    CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
    CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);
    CREATE INDEX IF NOT EXISTS idx_modules_assessment ON assessment_modules(assessment_id);
    CREATE INDEX IF NOT EXISTS idx_assessments_created ON assessments(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_remediation_status ON remediation(status);
    CREATE INDEX IF NOT EXISTS idx_monitoring_target ON monitoring_schedules(target);
    CREATE INDEX IF NOT EXISTS idx_authorizations_target ON authorizations(target);
    CREATE INDEX IF NOT EXISTS idx_clients_name ON clients(name);
    CREATE INDEX IF NOT EXISTS idx_projects_client ON projects(client_id);
    CREATE INDEX IF NOT EXISTS idx_retests_fingerprint ON retests(finding_fingerprint);
    CREATE INDEX IF NOT EXISTS idx_finding_reviews_fingerprint ON finding_reviews(fingerprint);
    """
    try:
        conn.executescript(indices_sql)
    except Exception as e:
        logger.debug(f"Indices creation notice: {e}")

    logger.debug("Database migrations applied successfully.")
