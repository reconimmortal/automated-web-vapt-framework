# Automated Web Application Vulnerability Assessment & Penetration Testing Framework

A defensive, safe, and **non-destructive** web application security assessment and vulnerability management framework for Windows local development. Only passive or low-impact, read-only checks are performed against authorized targets.

**Developed by Logeshwaran**

This is a first-pass assessment helper focused on the OWASP Top 10:2025 taxonomy. It is intended only for authorized client engagements, approved bug bounty programs, and local labs. Read [Coverage and limitations](docs/COVERAGE.md) before relying on findings. Automated scanning cannot find every vulnerability; access control, authentication, business logic, and application-specific behavior still require manual testing.

The category names follow the official [OWASP Top 10:2025](https://top10.owasp.org/2025/) list.

---

## Requirements

- Python 3.10+ (Windows)
- PowerShell 5.1+ (or Windows Terminal)

---

## Windows Local Development Setup (PowerShell)

Run the following commands **exactly** in order from the project root (`vapt project`).

### 1. Create Virtual Environment

```powershell
python -m venv venv
```

### 2. Activate Virtual Environment

```powershell
.\venv\Scripts\Activate.ps1
```

If PowerShell blocks script execution, allow it for the current session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
```

### 3. Install Requirements

```powershell
pip install -r requirements.txt
```

### 4. Copy the Environment Template

```powershell
Copy-Item .env.example .env
```

> Edit `.env` and change `SECRET_KEY` to a long random value before use.

### 5. Run the Flask Application

```powershell
python app.py
```

Open **[http://127.0.0.1:5000](http://127.0.0.1:5000)** in your web browser.

### 6. Run with Waitress (Local Deployment)

```powershell
python app.py --waitress
```

Optionally, enable waitress implicitly via environment:

```powershell
$env:USE_WAITRESS = "true"
python app.py
```

Waitress binds to `127.0.0.1:5000` using `FLASK_HOST` / `FLASK_PORT` from `.env`.

---

## Docker (local use)

The image uses a slim Python base, runs as a non-root user, and has a health check. Compose publishes the web UI on `127.0.0.1:5000` only, with named volumes for the SQLite database and generated reports. `.env`, virtual environments, databases, logs, and reports are excluded from the build context.

In PowerShell, set the runtime values in the current shell; Compose requires an explicit signing key and does not need a project `.env` file:

```powershell
$env:SECRET_KEY = python -c "import secrets; print(secrets.token_urlsafe(48))"
$env:AUTHORIZED_LAB_MODE = "false"
docker compose up --build -d
docker compose ps
docker compose down
```

Set `AUTHORIZED_LAB_MODE=true` only when assessing your own local lab. The container's loopback-bound UI is for local use, not a production deployment configuration.

---

## Database (SQLite)

- **File**: `database/webvapt.db`
- SQLite with Write-Ahead Logging (WAL) and busy-timeout protection.
- All tables and column migrations are created **automatically on first application startup** — no manual SQL required.

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `SECRET_KEY` | `dev-...` (fallback) | Flask session signing key |
| `DATABASE_URL` | `sqlite:///database/webvapt.db` | SQLite database location |
| `AUTHORIZED_LAB_MODE` | `false` | Allow scanning localhost / private (RFC1918) targets. Set `true` **only** for your own authorized lab targets (OWASP Juice Shop, WebGoat, DVWA) |
| `REQUEST_TIMEOUT` | `15` | Outbound HTTP request timeout (seconds) |
| `MAX_SCAN_DURATION` | `900` | Maximum assessment duration (seconds); `.env` overrides this default |

---

## Safe, Non-Destructive Assessment Modules

The framework executes only non-intrusive, passive security audits:

1. **HTTP Response & Redirect Checks** - status codes, redirect chains, and server banners.
2. **DNS Lookup** - A, AAAA, MX, TXT, NS, CNAME, SOA records via `dnspython`.
3. **WHOIS Lookup** - registrar and expiry metadata via `python-whois` + `tldextract`, with graceful fallback.
4. **TLS Certificate Metadata** - validity, issuer, expiry, SANs, protocol/cipher negotiation.
5. **Security Headers** - HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy.
6. **Cookie Flags** - `Secure`, `HttpOnly`, and `SameSite` checks.
7. **Robots.txt** - sensitive path and Sitemap inspection.
8. **Technology Fingerprinting** - passive CMS / web server / framework recognition.
9. **PDF Report Generation** - executive assessment reports via `reportlab`.

The scanner isolates module timeouts, continues with later checks, reports actual durations, and marks modules not started at the overall deadline. Partial scans are not numerically scored. Findings include evidence, an observation confidence label, false-positive notes, a 2025 category mapping, and remediation guidance. Optional engagement profiles enforce listed targets and testing windows, audit scope decisions, and apply request-rate limits.

Bug bounty testers must read the program policy first; many programs restrict automated scanning. The default profile rate is deliberately low. No test sends exploit payloads, performs brute force, or changes target state.

## Strictly Excluded (Never Performed)

- SQL injection or XSS payload injection
- Brute-force / password attacks
- Exploitation or shell payloads
- Destructive or DoS-like scanners
- Aggressive network port sweeping *(port discovery is opt-in and disabled by default)*

---

## CLI Usage

### Validate and scan a target

```powershell
python run.py --target https://example.com --quick
```

### Export multi-format reports

```powershell
python run.py --target https://example.com --pdf --json --csv --sarif
```

### Compare two completed scans

```powershell
python run.py --compare SCAN_ID_A SCAN_ID_B
```

### Retest a completed assessment

Run a newly authorized assessment of the same in-scope target, passing the baseline assessment ID:

```powershell
$env:AUTHORIZED_LAB_MODE = "true"
python run.py --target http://127.0.0.1:3000 --authorize --retest-before BASELINE_ASSESSMENT_ID
```

The retest report labels findings Fixed, Still open, or New by stable fingerprint. A missing finding is called Fixed only when its source module succeeded in the retest.

### Review a finding

On a completed assessment, choose **False positive** or **Accepted risk** and provide both your name and a note. The disposition is stored for that target and finding fingerprint, excluded from posture scoring, and included in the PDF review appendix.

### Run the localhost validation harness

The harness starts temporary, labelled HTTPS fixtures bound to `127.0.0.1`, blocks non-loopback HTTP/socket traffic, runs misconfigured and clean modes, and writes measured results to `docs/LAB_VALIDATION.md`:

```powershell
$env:AUTHORIZED_LAB_MODE = "true"
python tests/validation/run_validation.py
```

The optional Juice Shop and DVWA instructions and unfilled results table are in [docs/LAB_VALIDATION.md](docs/LAB_VALIDATION.md). They are not contacted by the harness. Public targets must not be used without explicit owner authorization and policy approval; many bug bounty programs restrict automated scanning.

### Launch the web dashboard

```powershell
python run.py --server
```