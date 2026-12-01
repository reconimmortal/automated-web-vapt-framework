"""Run labelled, localhost-only scans and generate docs/LAB_VALIDATION.md."""

from __future__ import annotations

import json
import ipaddress
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Set
from urllib.parse import urlparse
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
GROUND_TRUTH_PATH = Path(__file__).with_name("ground_truth.json")
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def classify_finding(finding: Dict[str, Any]) -> str | None:
    """Map known fixture-relevant finding titles to ground-truth labels."""
    title = str(finding.get("title", "")).lower()
    category = str(finding.get("category", "")).lower()

    if "unsafe-inline" in title or ("content security policy" in title and "unsafe" in title):
        return "weak_csp"
    if "strict transport security" in title or "hsts" in title:
        return "missing_hsts"
    if "x-frame-options" in title or "clickjacking" in title:
        return "missing_x_frame_options"
    if "x-content-type-options" in title:
        return "missing_x_content_type_options"
    if "referrer-policy" in title:
        return "missing_referrer_policy"
    if "permissions-policy" in title:
        return "missing_permissions_policy"
    if "missing 'secure' flag" in title:
        return "cookie_missing_secure"
    if "missing 'httponly' flag" in title:
        return "cookie_missing_httponly"
    if "missing 'samesite' attribute" in title:
        return "cookie_missing_samesite"
    if "server" in title and any(word in title for word in ("version", "banner", "header")):
        return "server_banner_disclosure"
    if "security.txt" in title and "missing" in title:
        return "missing_security_txt"
    if "dangerous http methods advertised" in title:
        return "dangerous_http_methods_advertised"
    if "http trace method enabled" in title:
        return "dangerous_http_methods_advertised"
    return None


def calculate_metrics(
    expected: Dict[str, Set[str]],
    detected: Dict[str, Set[str]],
) -> Dict[str, Dict[str, Any]]:
    """Calculate labelled-case precision and recall using mode-level presence."""
    finding_types = sorted(set().union(*expected.values(), *detected.values()))
    metrics: Dict[str, Dict[str, Any]] = {}
    for finding_type in finding_types:
        true_positive = sum(
            finding_type in expected.get(mode, set()) and finding_type in detected.get(mode, set())
            for mode in expected
        )
        false_negative = sum(
            finding_type in expected.get(mode, set()) and finding_type not in detected.get(mode, set())
            for mode in expected
        )
        false_positive = sum(
            finding_type not in expected.get(mode, set()) and finding_type in detected.get(mode, set())
            for mode in expected
        )
        precision_denominator = true_positive + false_positive
        recall_denominator = true_positive + false_negative
        metrics[finding_type] = {
            "detected": true_positive,
            "missed": false_negative,
            "false_positives": false_positive,
            "precision": true_positive / precision_denominator if precision_denominator else None,
            "recall": true_positive / recall_denominator if recall_denominator else None,
        }
    return metrics


def _create_local_certificate(directory: Path) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
    ])
    now = datetime.now(timezone.utc)
    certificate_builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
            ]),
            critical=False,
        )
    )
    not_before = now - timedelta(minutes=5)
    not_after = now + timedelta(days=1)
    if hasattr(certificate_builder, "not_valid_before_utc"):
        certificate_builder = certificate_builder.not_valid_before_utc(not_before)
        certificate_builder = certificate_builder.not_valid_after_utc(not_after)
    else:
        certificate_builder = certificate_builder.not_valid_before(not_before.replace(tzinfo=None))
        certificate_builder = certificate_builder.not_valid_after(not_after.replace(tzinfo=None))
    certificate = certificate_builder.sign(private_key, hashes.SHA256())
    key_path = directory / "localhost-validation-key.pem"
    cert_path = directory / "localhost-validation-cert.pem"
    key_path.write_bytes(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def _local_http_guard(original_request):
    def request(session, method, url, *args, **kwargs):
        hostname = (urlparse(str(url)).hostname or "").lower()
        if hostname not in LOOPBACK_HOSTS:
            raise RuntimeError(f"Validation harness blocked non-loopback HTTP request to {hostname}.")
        return original_request(session, method, url, *args, **kwargs)
    return request


def _assert_loopback_address(address: Any) -> None:
    if not isinstance(address, tuple) or not address:
        raise RuntimeError("Validation harness blocked an unrecognized network destination.")
    hostname = str(address[0]).lower()
    if hostname in LOOPBACK_HOSTS:
        return
    try:
        if ipaddress.ip_address(hostname).is_loopback:
            return
    except ValueError:
        pass
    raise RuntimeError(f"Validation harness blocked non-loopback socket traffic to {hostname}.")


def _loopback_socket_guard(method):
    def guarded(sock, *args, **kwargs):
        _assert_loopback_address(args[-1])
        return method(sock, *args, **kwargs)
    return guarded


def run_mode(mode: str, work_dir: Path) -> Dict[str, Any]:
    """Run one standard-profile assessment against a temporary loopback fixture."""
    os.environ["VERIFY_SSL"] = "false"
    os.environ["NO_PROXY"] = "127.0.0.1,localhost,::1"
    os.environ["no_proxy"] = os.environ["NO_PROXY"]

    from database.db import init_db
    from modules.database_manager import db_manager
    from modules.report_generator import generate_pdf_report
    import modules.scanner as scanner
    from server import create_validation_server

    cert_path, key_path = _create_local_certificate(work_dir)
    server = create_validation_server(mode, cert_path, key_path)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    target = f"https://127.0.0.1:{server.server_address[1]}/"
    db_path = work_dir / f"{mode}.sqlite3"
    db_manager.set_db_path_override(db_path)
    init_db(db_path)
    assessment_id = db_manager.create_assessment(
        target=target,
        normalized_url=target,
        options={
            "profile": "STANDARD",
            "scan_profile": "STANDARD",
            "authorized_consent": True,
            "operator": "Local validation harness",
            "max_duration": 120,
            "timeout": 3,
            "port_scan": False,
        },
    )

    def write_report(assessment, findings, modules=None, output_path=None, attack_surface=None):
        return generate_pdf_report(
            assessment,
            findings,
            modules=modules,
            output_path=work_dir / f"{assessment_id}.pdf",
            attack_surface=attack_surface,
        )

    import requests
    import socket
    original_request = requests.sessions.Session.request
    assessment = None
    findings = []
    modules = []
    try:
        with (
            patch.object(requests.sessions.Session, "request", _local_http_guard(original_request)),
            patch.object(socket.socket, "connect", _loopback_socket_guard(socket.socket.connect)),
            patch.object(socket.socket, "connect_ex", _loopback_socket_guard(socket.socket.connect_ex)),
            patch.object(socket.socket, "sendto", _loopback_socket_guard(socket.socket.sendto)),
            patch.object(scanner, "generate_pdf_report", side_effect=write_report),
            patch.object(scanner, "export_assessment_json", return_value=None),
            patch.object(scanner, "export_assessment_csv", return_value=None),
            patch.object(scanner, "export_assessment_sarif", return_value=None),
            patch.object(scanner, "correlate_technologies_with_cves", return_value=([], [])),
        ):
            result = scanner.execute_pipeline(
                assessment_id,
                target,
                options={
                    "profile": "STANDARD",
                    "scan_profile": "STANDARD",
                    "authorized_consent": True,
                    "operator": "Local validation harness",
                    "max_duration": 120,
                    "timeout": 3,
                    "port_scan": False,
                    "preflight": True,
                },
            )
        if result.get("status") != "COMPLETED":
            raise RuntimeError(f"{mode} fixture assessment did not complete: {result!r}")
        assessment = db_manager.get_assessment(assessment_id)
        findings = db_manager.get_findings(assessment_id)
        modules = db_manager.get_module_results(assessment_id)
    finally:
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=3)
        db_manager.clear_db_path_override()
    if assessment is None:
        raise RuntimeError(f"{mode} fixture assessment record could not be read.")
    observed_types = {
        finding_type
        for finding in findings
        if (finding_type := classify_finding(finding)) is not None
    }
    unscored = sorted(
        str(finding.get("title", "Untitled"))
        for finding in findings
        if classify_finding(finding) is None
    )
    print(f"\n[{mode.upper()}] Target: {target}")
    print(f"[{mode.upper()}] Assessment: {assessment_id}")
    print(f"[{mode.upper()}] Status: {assessment.get('assessment_status')}")
    print(f"[{mode.upper()}] Coverage: {assessment.get('assessment_coverage')}%")
    print(f"[{mode.upper()}] Labelled findings detected: {', '.join(sorted(observed_types)) or 'None'}")
    print(f"[{mode.upper()}] Other findings not scored: {', '.join(unscored) or 'None'}")
    print(f"[{mode.upper()}] Modules: {len(modules)} recorded")
    return {
        "target": target,
        "assessment_id": assessment_id,
        "status": assessment.get("assessment_status"),
        "coverage": assessment.get("assessment_coverage"),
        "detected": observed_types,
        "unscored": unscored,
    }


def _ratio(value: float | None) -> str:
    return "N/A" if value is None else f"{value * 100:.1f}%"


def generate_validation_markdown(
    results: Dict[str, Dict[str, Any]],
    metrics: Dict[str, Dict[str, Any]],
    tool_version: str,
    commit_hash: str,
    working_tree_state: str,
    generated_at: str,
) -> str:
    expected_labels = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    lines = [
        "# Local Lab Validation",
        "",
        f"- Generated (UTC): `{generated_at}`",
        f"- Framework version: `{tool_version}`",
        f"- Commit hash: `{commit_hash}`",
        f"- Working tree at run: `{working_tree_state}`",
        "- Scope: temporary HTTPS fixtures bound to `127.0.0.1`; no public targets were contacted.",
        "- Modes: labelled misconfigured fixture and clean fixture.",
        "- Metric unit: finding-type presence per mode; duplicate instances do not increase counts.",
        "",
        "## Ground truth",
        "",
        "| Mode | Expected labelled findings |",
        "| --- | --- |",
        f"| Misconfigured | {', '.join(expected_labels['misconfigured'])} |",
        f"| Clean | {', '.join(expected_labels['clean']) or 'None'} |",
        "",
        "## Results from this run",
        "",
        "| Finding type | Detected | Missed | False positives | Precision | Recall |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for finding_type, values in sorted(metrics.items()):
        lines.append(
            f"| `{finding_type}` | {values['detected']} | {values['missed']} | "
            f"{values['false_positives']} | {_ratio(values['precision'])} | {_ratio(values['recall'])} |"
        )
    lines.extend(["", "## Per-mode run records", ""])
    for mode in ("misconfigured", "clean"):
        result = results[mode]
        lines.extend([
            f"### {mode.title()}",
            "",
            f"- Target: `{result['target']}`",
            f"- Assessment ID: `{result['assessment_id']}`",
            f"- Assessment status: `{result['status']}`",
            f"- Coverage: `{result['coverage']}%`",
            f"- Detected: {', '.join(sorted(result['detected'])) or 'None'}",
            f"- Missed: {', '.join(sorted(set(expected_labels[mode]) - result['detected'])) or 'None'}",
            f"- False positives in clean mode: {', '.join(sorted(result['detected'] - set(expected_labels[mode]))) or 'None'}",
            f"- Other findings excluded from labelled metrics: {', '.join(result['unscored']) or 'None'}",
            "",
        ])
    lines.extend([
        "## Interpretation",
        "",
        "These measurements apply only to the fixture labels above. They are not a claim of overall vulnerability coverage or real-world recall. "
        "The framework is a first-pass helper; manual testing remains necessary, and automated scanning cannot find every vulnerability.",
        "",
        "## Optional lab validation (not run in this report)",
        "",
        "The following results table remains blank until each target is actually tested. Keep `AUTHORIZED_LAB_MODE=true` only for local labs.",
        "",
        "| Lab | Run date | Detected | Missed | False positives | Precision | Recall |",
        "| --- | --- | --- | --- | --- | --- | --- |",
        "| OWASP Juice Shop (`http://127.0.0.1:3000`) | | | | | | |",
        "| DVWA (`http://127.0.0.1:8080`) | | | | | | |",
        "| testphp.vulnweb.com (external; explicit owner authorization required) | | | | | | |",
        "",
        "### OWASP Juice Shop (optional, local)",
        "",
        "```powershell",
        "docker run --rm -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop",
        "$env:AUTHORIZED_LAB_MODE = 'true'",
        "python run.py --target http://127.0.0.1:3000 --profile STANDARD --authorize",
        "docker stop juice-shop",
        "```",
        "",
        "### DVWA (optional, local)",
        "",
        "```powershell",
        "docker run --rm -d --name dvwa -p 127.0.0.1:8080:80 vulnerables/web-dvwa",
        "$env:AUTHORIZED_LAB_MODE = 'true'",
        "# Open http://127.0.0.1:8080/setup.php locally and initialize the lab database.",
        "python run.py --target http://127.0.0.1:8080 --profile STANDARD --authorize",
        "docker stop dvwa",
        "```",
        "",
        "### testphp.vulnweb.com (optional, external)",
        "",
        "This framework did not contact this public host. Before any run, obtain written authorization from the owner, confirm current rules permit automated testing, and set a scoped engagement profile with the exact host, authorization reference, testing window, and rate limit. Do not rely on `--authorize` alone for an external target.",
        "",
        "Only if the owner has explicitly authorized this assessment and the applicable policy permits automation:",
        "",
        "1. Set `AUTHORIZED_LAB_MODE=false`; do not enable local-lab mode for a public host.",
        "2. Start the UI with `python run.py --server` and open `http://127.0.0.1:5000/scan`.",
        "3. Enter `https://testphp.vulnweb.com` and expand **Engagement profile**.",
        "4. Select **Bug bounty**, enter the exact in-scope domain from the policy, record the policy reference, and list all exclusions.",
        "5. Enter the policy-approved testing window in UTC dates and keep the conservative default rate of 0.2 requests/second or lower if required.",
        "6. Leave port scanning disabled, confirm authorization, and launch the STANDARD profile only during the approved window.",
        "7. Stop the assessment if the policy or owner requires it; fill the results table only from the completed report.",
        "",
        "Do not test this host if you cannot independently verify authorization and current program rules.",
        "",
    ])
    return "\n".join(lines)


def main() -> int:
    if os.environ.get("AUTHORIZED_LAB_MODE", "").strip().lower() != "true":
        print("ERROR: Set AUTHORIZED_LAB_MODE=true before running the localhost validation harness.")
        return 2

    os.environ["VERIFY_SSL"] = "false"
    os.environ["NO_PROXY"] = "127.0.0.1,localhost,::1"
    os.environ["no_proxy"] = os.environ["NO_PROXY"]
    sys.path.insert(0, str(ROOT))
    sys.path.insert(0, str(Path(__file__).resolve().parent))

    from config import config

    expected_data = json.loads(GROUND_TRUTH_PATH.read_text(encoding="utf-8"))
    expected = {
        mode: set(expected_data[mode])
        for mode in ("misconfigured", "clean")
    }
    try:
        with tempfile.TemporaryDirectory(prefix="webvapt-validation-") as temp_name:
            work_dir = Path(temp_name)
            results = {
                mode: run_mode(mode, work_dir)
                for mode in ("misconfigured", "clean")
            }
    except Exception as exc:
        print(f"ERROR: Local fixture validation failed: {exc}")
        return 1

    detected = {mode: results[mode]["detected"] for mode in results}
    metrics = calculate_metrics(expected, detected)
    print("\nFinding type | Detected | Missed | False positives | Precision | Recall")
    for finding_type, values in sorted(metrics.items()):
        print(
            f"{finding_type} | {values['detected']} | {values['missed']} | "
            f"{values['false_positives']} | {_ratio(values['precision'])} | {_ratio(values['recall'])}"
        )

    try:
        commit_hash = subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=ROOT,
            text=True,
            stderr=subprocess.PIPE,
        ).strip()
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: Could not read the repository commit hash: {exc}")
        return 1
    try:
        status_output = subprocess.check_output(
            ["git", "status", "--porcelain"],
            cwd=ROOT,
            text=True,
            stderr=subprocess.PIPE,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: Could not inspect the repository working-tree state: {exc}")
        return 1
    working_tree_state = "clean" if not status_output.strip() else "dirty; uncommitted changes were present"
    generated_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    report = generate_validation_markdown(
        results,
        metrics,
        tool_version=config.VERSION,
        commit_hash=commit_hash,
        working_tree_state=working_tree_state,
        generated_at=generated_at,
    )
    report_path = ROOT / "docs" / "LAB_VALIDATION.md"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(report, encoding="utf-8", newline="\n")
    print(f"\nGenerated {report_path.relative_to(ROOT)} from the two completed localhost runs.")
    print(f"Framework version: {config.VERSION}; commit: {commit_hash}; generated UTC: {generated_at}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
