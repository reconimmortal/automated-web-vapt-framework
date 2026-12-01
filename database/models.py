"""Database schemas, SQL table definitions, and index structures for Web VAPT Framework."""

from __future__ import annotations

CREATE_TABLES_SQL = """
-- Targets Registry
CREATE TABLE IF NOT EXISTS targets (
    id TEXT PRIMARY KEY,
    raw_target TEXT NOT NULL,
    normalized_url TEXT NOT NULL UNIQUE,
    hostname TEXT NOT NULL,
    ip_address TEXT,
    apex_domain TEXT,
    scope TEXT NOT NULL DEFAULT 'TARGET_DOMAIN',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- Assessments History
CREATE TABLE IF NOT EXISTS assessments (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'PENDING',
    start_time TEXT NOT NULL,
    end_time TEXT,
    risk_level TEXT,
    risk_score REAL,
    security_score REAL,
    assessment_coverage REAL DEFAULT 0.0,
    assessment_status TEXT DEFAULT 'PENDING',
    assessment_confidence TEXT,
    assessment_warning TEXT,
total_findings INTEGER DEFAULT 0,
    critical_count INTEGER DEFAULT 0,
    high_count INTEGER DEFAULT 0,
    medium_count INTEGER DEFAULT 0,
    low_count INTEGER DEFAULT 0,
    info_count INTEGER DEFAULT 0,
    report_path TEXT,
    options_json TEXT,
    current_module TEXT,
    error_message TEXT,
    completed_at TEXT,
    updated_at TEXT,
    created_at TEXT NOT NULL
);

-- Normalized Security Findings
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    finding_id TEXT,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    finding_type TEXT NOT NULL DEFAULT 'VULNERABILITY',
    category TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT NOT NULL,
    impact TEXT,
    recommendation TEXT NOT NULL,
    owasp TEXT,
    owasp_id TEXT,
    owasp_name TEXT,
    owasp_version TEXT,
    cwe TEXT,
    cvss REAL,
    confidence TEXT NOT NULL DEFAULT 'HIGH',
    confidence_level TEXT,
    false_positive_notes TEXT,
    url_checked TEXT,
    status TEXT NOT NULL DEFAULT 'CONFIRMED',
    scope TEXT NOT NULL DEFAULT 'TARGET_DOMAIN',
    validated INTEGER NOT NULL DEFAULT 1,
    remediation_effort TEXT DEFAULT 'LOW',
    remediation_status TEXT DEFAULT 'OPEN',
    remediation_notes TEXT,
    target TEXT,
    affected_component TEXT,
    fingerprint TEXT,
    source_modules_json TEXT,
    first_seen TEXT,
    last_seen TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments (id) ON DELETE CASCADE
);

-- Assessment Module Execution Logs
CREATE TABLE IF NOT EXISTS assessment_modules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    module_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'SUCCESS',
    duration_seconds REAL DEFAULT 0.0,
    data_json TEXT,
    errors_json TEXT,
    warnings_json TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments (id) ON DELETE CASCADE
);

-- Attack Surface Inventory Map
CREATE TABLE IF NOT EXISTS attack_surface (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL UNIQUE,
    target TEXT NOT NULL,
    domains_json TEXT,
    subdomains_json TEXT,
    ips_json TEXT,
    ports_json TEXT,
    services_json TEXT,
    technologies_json TEXT,
    apis_json TEXT,
    endpoints_json TEXT,
    total_nodes INTEGER DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments (id) ON DELETE CASCADE
);

-- Detected Technologies & Component Fingerprints
CREATE TABLE IF NOT EXISTS technologies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT,
    version TEXT,
    confidence TEXT DEFAULT 'HIGH',
    detected_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments (id) ON DELETE CASCADE
);

-- Correlated CVE Vulnerability Matches
CREATE TABLE IF NOT EXISTS cve_matches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    product TEXT NOT NULL,
    version TEXT NOT NULL,
    cvss_score REAL DEFAULT 0.0,
    severity TEXT NOT NULL,
    match_confidence TEXT NOT NULL,
    summary TEXT,
    reference_url TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments (id) ON DELETE CASCADE
);

-- Threat Intelligence & IP Reputation Telemetry
CREATE TABLE IF NOT EXISTS threat_intelligence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    ip_address TEXT,
    hostname TEXT,
    asn TEXT,
    provider TEXT,
    is_blacklisted INTEGER DEFAULT 0,
    blocklists_json TEXT,
    status TEXT DEFAULT 'AVAILABLE',
    created_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments (id) ON DELETE CASCADE
);

-- Remediation Lifecycle Tracking
CREATE TABLE IF NOT EXISTS remediation (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_fingerprint TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    target TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    assigned_owner TEXT,
    notes TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_at TEXT,
    retest_result TEXT
);

-- Continuous Security Monitoring Schedules
CREATE TABLE IF NOT EXISTS monitoring_schedules (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    interval_minutes INTEGER NOT NULL DEFAULT 1440,
    options_json TEXT,
    last_run TEXT,
    next_run TEXT,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    created_at TEXT NOT NULL
);

-- Scan-to-Scan Comparison Diffs
CREATE TABLE IF NOT EXISTS scan_comparisons (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    base_assessment_id TEXT NOT NULL,
    comparison_assessment_id TEXT NOT NULL,
    target TEXT NOT NULL,
    new_count INTEGER DEFAULT 0,
    resolved_count INTEGER DEFAULT 0,
    unchanged_count INTEGER DEFAULT 0,
    regressed_count INTEGER DEFAULT 0,
    score_delta REAL DEFAULT 0.0,
    comparison_json TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (base_assessment_id) REFERENCES assessments (id) ON DELETE CASCADE,
    FOREIGN KEY (comparison_assessment_id) REFERENCES assessments (id) ON DELETE CASCADE
);

-- Organizations & Clients Hierarchy
CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS clients (
    id TEXT PRIMARY KEY,
    organization TEXT NOT NULL,
    name TEXT NOT NULL,
    contact_email TEXT,
    notes TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    created_at TEXT NOT NULL,
    FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE CASCADE
);

-- Target Authorizations
CREATE TABLE IF NOT EXISTS authorizations (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'TARGET_DOMAIN',
    authorized_by TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'AUTHORIZED',
    client_id TEXT,
    project_id TEXT,
    start_date TEXT,
    end_date TEXT,
    allowed_ports TEXT,
    notes TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (client_id) REFERENCES clients(id) ON DELETE SET NULL,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE SET NULL
);

-- Retest Verification History
CREATE TABLE IF NOT EXISTS retests (
    id TEXT PRIMARY KEY,
    finding_fingerprint TEXT NOT NULL,
    assessment_id TEXT NOT NULL,
    retest_date TEXT NOT NULL,
    status TEXT NOT NULL,
    previous_evidence TEXT,
    new_evidence TEXT,
    notes TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (assessment_id) REFERENCES assessments (id) ON DELETE CASCADE
);

-- Human-reviewed finding dispositions, scoped to a normalized target and fingerprint
CREATE TABLE IF NOT EXISTS finding_reviews (
    target TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('FALSE_POSITIVE', 'ACCEPTED_RISK')),
    reviewer TEXT NOT NULL,
    note TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (target, fingerprint)
);

-- Audit / Framework Event Log Table
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT,
    timestamp TEXT NOT NULL,
    level TEXT NOT NULL,
    module TEXT NOT NULL,
    message TEXT NOT NULL,
    actor TEXT DEFAULT 'SYSTEM',
    details_json TEXT,
    FOREIGN KEY (assessment_id) REFERENCES assessments (id) ON DELETE SET NULL
);
"""

