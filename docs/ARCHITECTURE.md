# Web VAPT Framework — Architecture & Design Specification

## 1. System Overview

The **Automated Web Application Vulnerability Assessment and Penetration Testing (Web VAPT) Framework** is engineered around a modular, pipeline-driven architecture. The platform operates on a separation of concerns principle, dividing ingestion, normalization, scanning, scoring, reporting, and persistence into discrete, decoupled components.

---

## 2. Component Pipeline Architecture

```text
+------------------------------------------------------------------------------------------------+
|                                    TARGET INGESTION LAYER                                      |
|  - CLI Interface (`run.py`)                               - Web Dashboard UI (`app.py`)       |
+------------------------------------------------------------------------------------------------+
                                                 |
                                                 v
+------------------------------------------------------------------------------------------------+
|                               TARGET VALIDATION & NORMALIZATION                                |
|  - RFC 1123 Hostname Validation                           - Canonical Scheme / Netloc Parsing  |
|  - IPv4 Address Integrity                                  - Safe DNS Resolvability Checks     |
+------------------------------------------------------------------------------------------------+
                                                 |
                                                 v
+------------------------------------------------------------------------------------------------+
|                                 CORE ASSESSMENT ORCHESTRATOR                                   |
|                                     (`modules/scanner.py`)                                     |
|                                                                                                |
|  [Stage 1: Reconnaissance]      [Stage 2: WAF Detection]      [Stage 3: Subdomain Enum]        |
|  - DNS Enumeration (dnspython)  - Cloudflare, AWS, ModSec     - Concurrent DNS Mapping         |
|  - Tech Fingerprinting          - Perimeter Defense Audit     - Staging & Shadow IT Detection  |
|  - Robots & Sitemap Analysis                                                                   |
|                                                                                                |
|  [Stage 4: Threat Intelligence] [Stage 5: Email Security]     [Stage 6: RFC 9116 VDP Policy]   |
|  - Reverse DNS (PTR) Lookup     - SPF / DMARC DNS Records     - security.txt Validation        |
|  - DNSBL Reputation Checks      - Anti-Spoofing & BEC Audit   - PGP Key & Expiry Tracking      |
|                                                                                                |
|  [Stage 7: SSL/TLS Audit]       [Stage 8: Security Headers]   [Stage 9: HTTP Methods]          |
|  - X.509 Certificate Parsing    - HSTS, CSP, XFO, XCTO        - Verb Tampering (OPTIONS)       |
|  - Deprecated Protocol Check    - Cookie Flags (Secure/Http)  - Cross-Site Tracing (TRACE)     |
|                                                                                                |
|  [Stage 10: Port Discovery]     [Stage 11: Content Discovery] [Stage 12: API & GraphQL]        |
|  - Threaded Socket Scanner      - Sensitive Files (.git, .env)- GraphQL Introspection          |
|  - Dangerous DB Port Exposure   - Soft-404 Filtering          - Swagger / OpenAPI Discovery    |
|                                                                                                |
|  [Stage 13: CMS & Framework]    [Stage 14: SRI Asset Audit]   [Stage 15: Client-Side JS]       |
|  - WordPress User Enumeration   - Subresource Integrity Check - AWS / Stripe Secret Leaks      |
|  - Spring Boot / Laravel Logs   - CDN Tampering Defense       - Hardcoded Token Detection      |
|                                                                                                |
|  [Stage 16: Vuln Probing]                                                                      |
|  - CORS Misconfigurations (Arbitrary Origin Reflections)                                       |
|  - HTML Source Comment Leakage                                                                 |
+------------------------------------------------------------------------------------------------+
                                                 |
                                                 v
+------------------------------------------------------------------------------------------------+
|                                DETERMINISTIC RISK SCORING ENGINE                               |
|                                   (`modules/risk_engine.py`)                                   |
|  - Finding Deduplication & Severity Aggregation                                                |
|  - Quantitative Risk Score: Raw Risk = (10*Crit) + (7*High) + (4*Med) + (1*Low)                |
|  - Posture Metric: Security Score = max(0, 100 - (25*Crit + 15*High + 8*Med + 2*Low))          |
|  - Standards Taxonomy: OWASP Top 10:2025 & CWE Identifier Mapping                           |
+------------------------------------------------------------------------------------------------+
                                                 |
                                                 v
+------------------------------------------------+-----------------------------------------------+
|         SQLITE PERSISTENCE LAYER               |            REPORT GENERATION ENGINE           |
|  - WAL Journaling Mode                         |  - ReportLab PDF Generation                   |
|  - Foreign Key Constraints                     |  - Executive Summary & Severity Breakdown     |
|  - Tables: assessments, findings,              |  - Technical Findings & Remediation Guides    |
|    assessment_modules, audit_logs              |  - Downloadable Artifact (`reports/`)         |
+------------------------------------------------+-----------------------------------------------+
```

---

## 3. Database Schema & Data Models

The persistence layer uses SQLite with Write-Ahead Logging (`PRAGMA journal_mode=WAL`) to allow concurrent reads and writes from background scan workers without locking the web server.

### Entity Relationship Model

- **`assessments`**: Stores top-level scan metadata, overall risk score, security score, finding counters, and timestamps.
- **`findings`**: Records individual security vulnerabilities linked via foreign key (`ON DELETE CASCADE`) to an assessment.
- **`assessment_modules`**: Stores execution traces, execution duration (seconds), serialized raw diagnostic data, and errors per stage.
- **`audit_logs`**: System event logs for debugging and operational monitoring.

---

## 4. Fault Isolation & Concurrency Model

1. **Independent Module Isolation**: Each scanning stage runs in an isolated `try...except` block within `modules/scanner.py`. A timeout or network error in one module (such as port scanning) will never crash other stages or abort the assessment lifecycle.
2. **Asynchronous Execution**: In the web application, scans run inside dedicated background daemon threads, returning immediately to the client and utilizing real-time API polling (`/api/assessment/<id>/status`) to refresh results upon completion.
