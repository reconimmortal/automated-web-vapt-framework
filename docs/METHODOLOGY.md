# Web VAPT Framework Security Assessment Methodology

## 1. Overview & Ethical Foundation
The **Web VAPT Framework** operates strictly as an authorized, non-destructive web application vulnerability assessment and penetration testing system. It adheres to industry-standard penetration testing frameworks:
- **OWASP Top 10:2025**: Standard for web application security awareness.
- **OWASP Web Security Testing Guide (WSTG v4.2)**: Comprehensive testing framework covering 12 evaluation categories.
- **Penetration Testing Execution Standard (PTES)**: Structured lifecycle from Pre-Engagement to Reporting.
- **CISA Known Exploited Vulnerabilities (KEV) Catalog**: Real-world threat-prioritized remediation.
- **FIRST Exploit Prediction Scoring System (EPSS v3)**: Probabilistic likelihood estimation of active in-the-wild exploitation.

---

## 2. Assessment Pipeline Phases

### Phase 1: Pre-Engagement & Scope Verification
- Verification of target authorization (`core/authorization.py`).
- Target normalization and canonical URL synthesis (`modules/target_validator.py`).
- Boundary constraint evaluation against `ScopePolicy` (`core/scope.py`).

### Phase 2: Passive & Active Reconnaissance
- DNS Records Analysis (A, AAAA, MX, TXT, NS, CNAME).
- HTTP Protocol auto-negotiation and TLS handshake.
- Web Application Firewall (WAF) fingerprinting (`modules/waf_detector.py`).
- Subdomain enumeration via active wordlists and certificate transparency logs.

### Phase 3: Infrastructure & Threat Intelligence
- Cloud host provider detection (AWS, Azure, GCP, Cloudflare, Fastly).
- Reverse DNS (PTR) validation.
- Real-time DNSBL blocklist reputation lookups.

### Phase 4: Application Architecture & Policy Auditing
- Email security records: SPF syntax validation and DMARC enforcement.
- RFC 9116 security policy discovery (`/.well-known/security.txt`).
- Interactive API console discovery (Swagger UI, ReDoc) and OpenAPI spec parsing.
- GraphQL introspection enablement probe.

### Phase 5: Cryptographic & Transport Security
- SSL/TLS certificate chain inspection, expiration telemetry, and deprecated protocol checking (TLS 1.0/1.1).
- HTTP Security Headers: Content-Security-Policy (CSP), HSTS, X-Frame-Options, X-Content-Type-Options.
- Cookie security attributes: `HttpOnly`, `Secure`, `SameSite` flags.

### Phase 6: Server & Method Configuration
- Safe HTTP Method audit: non-destructive read-back proof-of-state verification for dangerous verbs (PUT, DELETE, TRACE).
- Network socket port scanner with native multi-threading and external Nmap fallback.

### Phase 7: Content & Asset Discovery
- Sensitive resource enumeration: administrative consoles, exposed `.git` directories, `.env` configuration files, and backup archives.
- Subresource Integrity (SRI) verification for remote `<script>` tags.
- Client-side JavaScript static analysis for hardcoded API keys, secrets, and source map exposure.

### Phase 8: CVE Intelligence & Vulnerability Correlation
- Component version matching against curated CVE database.
- CVSS v3.1 base score attribution.
- Real-world threat contextualization via EPSS percentiles and CISA KEV flags.

### Phase 9: Deterministic Risk Engine & Posture Scoring
- Finding fingerprinting and deduplication (`core/deduplication.py`).
- Strict separation of **Security Posture Score** ($0 - 100$) from **Assessment Coverage** ($0 - 100\%$).
- Exclusion of inconclusive checks, unverified observations, and out-of-scope assets from target risk score.

### Phase 10: Multi-Format Reporting & Remediation Lifecycle
- Executive PDF Generation via ReportLab with defensive controls and WSTG mapping.
- OASIS SARIF v2.1.0, JSON, and CSV exports.
- Remediation tracking with scan-to-scan comparative diffing and retest verification.
