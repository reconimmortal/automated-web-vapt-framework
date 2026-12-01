"""Unified CLI and Web Application Launcher for Web VAPT Framework.

Allows running target validation and complete security assessments from the command line,
exporting multi-format reports (PDF, JSON, CSV, SARIF), comparing scans, or launching
the interactive Flask web dashboard. All assessment modules are safe and non-destructive.
"""

from __future__ import annotations

import argparse
import os
import sys
import time

from config import config
from core.retest import compare_retest_assessments
from core.logging_config import get_logger, setup_logger
from exports.csv_exporter import export_assessment_csv
from exports.json_exporter import export_assessment_json
from exports.sarif_exporter import export_assessment_sarif
from modules.database_manager import db_manager
from modules.report_generator import generate_retest_report_pdf
from modules.scanner import execute_pipeline
from modules.security_monitor import compare_assessments
from modules.target_validator import normalize_target, validate_target

BANNER = r"""
======================================================================
  __      __      ___.   ____   ___________________________________   
 /  \    /  \ ____\_ |__ \   \ /   /\______   \__    ___/\______   \  
 \   \/\/   // __ \| __ \ \   Y   /  |     ___/ |    |    |     ___/  
  \        /\  ___/| \_\ \ \     /   |    |     |    |    |    |      
   \__/\  /  \___  >___  /  \___/    |____|     |____|    |____|      
        \/       \/    \/                                             
    Automated Web Application Vulnerability Assessment & PenTesting    
======================================================================
"""


def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Automated Web Application Vulnerability Assessment & Penetration Testing Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
        "  python run.py --server\n"
        "  python run.py --target https://example.com --full\n"
        "  python run.py --target https://example.com --json --csv --sarif --pdf\n"
        "  python run.py --compare SCAN_ID_1 SCAN_ID_2\n",
    )

    parser.add_argument(
        "-t",
        "--target",
        type=str,
        help="Target URL, domain, or IPv4 address to assess",
    )
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Execute quick vulnerability audit profile",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="Execute deep, comprehensive multi-stage assessment profile",
    )
    parser.add_argument(
        "-s",
        "-w",
        "--server",
        "--web",
        dest="server",
        action="store_true",
        help="Launch the Flask web dashboard server",
    )
    parser.add_argument(
        "--https",
        "--ssl",
        action="store_true",
        help="Enable HTTPS / TLS encryption on the web dashboard (uses ad-hoc certificate)",
    )
    parser.add_argument(
        "--host",
        type=str,
        default=config.FLASK_HOST,
        help=f"Flask server host (default: {config.FLASK_HOST})",
    )
    parser.add_argument(
        "-p",
        "--port",
        type=int,
        default=config.FLASK_PORT,
        help=f"Flask server port (default: {config.FLASK_PORT})",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=config.DEFAULT_TIMEOUT,
        help=f"Network request timeout in seconds (default: {config.DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "--no-threat-intel",
        action="store_true",
        help="Skip external threat intelligence lookups",
    )
    parser.add_argument(
        "--authorize",
        action="store_true",
        help="Confirm that you own the target or have explicit written permission to assess it (mandatory)",
    )
    parser.add_argument(
        "--check-dns",
        action="store_true",
        help="Perform DNS resolution check during target validation",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Generate JSON assessment export",
    )
    parser.add_argument(
        "--csv",
        action="store_true",
        help="Generate CSV findings export",
    )
    parser.add_argument(
        "--sarif",
        action="store_true",
        help="Generate OASIS SARIF v2.1.0 report",
    )
    parser.add_argument(
        "--pdf",
        action="store_true",
        help="Generate Executive PDF report",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=str,
        help="Custom output path for generated assessment report",
    )
    parser.add_argument(
        "--compare",
        nargs=2,
        metavar=("SCAN_A", "SCAN_B"),
        help="Compare two assessment scan IDs and print posture diff",
    )
    parser.add_argument(
        "--retest-before",
        metavar="ASSESSMENT_ID",
        help="Run an authorized retest against the completed assessment's same target",
    )
    parser.add_argument(
        "--profile",
        type=str,
        choices=["QUICK", "STANDARD", "DEEP", "API", "AUTHENTICATED"],
        default="STANDARD",
        help="Scan profile to execute (default: STANDARD)",
    )
    parser.add_argument(
        "--ci",
        action="store_true",
        help="Enable CI/CD pipeline gate mode (fails with exit code 2 on critical vulnerabilities or low posture)",
    )
    parser.add_argument(
        "--min-score",
        type=float,
        default=70.0,
        help="Minimum security score threshold for CI/CD pass (default: 70.0)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose debug logging",
    )

    return parser.parse_args()


def run_cli_assessment(args: argparse.Namespace, logger) -> int:
    """Execute complete security assessment pipeline via CLI."""
    target = args.target
    print(BANNER)

    logger.info(f"Initiating security assessment against target: {target}")

    print(f"[*] [Phase 0] Validating target: {target}")
    val_result = validate_target(target, check_dns=args.check_dns)

    if not val_result.get("is_valid"):
        print(f"[-] Target Validation Failed: {val_result.get('reason')}")
        logger.error(f"Target validation failed for '{target}': {val_result.get('reason')}")
        return 1

    print("[+] Target syntax validated successfully:")
    print(f"    - Canonical URL : {val_result['normalized_url']}")
    print(f"    - Scheme        : {val_result['scheme'].upper()}")
    print(f"    - Hostname      : {val_result['hostname']}")
    print(f"    - Port          : {val_result['port']}")
    if val_result.get("ip_address"):
        print(f"    - Resolved IP   : {val_result['ip_address']}")

    # Mandatory authorization declaration for CLI-driven assessments.
    if not args.authorize:
        print(
            "\n[-] Authorization confirmation required: pass --authorize to confirm that you own "
            "the target or have explicit written permission to assess it before running a scan."
        )
        return 2

    if args.retest_before:
        baseline = db_manager.get_assessment(args.retest_before)
        if not baseline or str(baseline.get("status", "")).upper() != "COMPLETED":
            print("[-] Retest requires an existing completed baseline assessment.")
            return 2
        baseline_target = normalize_target(
            str(baseline.get("normalized_url") or baseline.get("target") or "")
        )
        if baseline_target != normalize_target(val_result["normalized_url"]):
            print("[-] Retest target mismatch: the target must match the completed baseline.")
            return 2

    # Register in database
    profile_val = "DEEP" if args.full else ("QUICK" if args.quick else args.profile)
    options = {
        "timeout": args.timeout,
        "no_threat_intel": args.no_threat_intel,
        "profile": profile_val,
        "scan_profile": profile_val,
        "authorized_consent": bool(args.authorize),
        "retest_of": args.retest_before,
    }
    assessment_id = db_manager.create_assessment(
        target=target,
        normalized_url=val_result["normalized_url"],
        options=options,
    )

    print(f"\n[+] Assessment Record Created: {assessment_id} (Profile: {profile_val})")
    print("=" * 70)
    print("           STARTING AUTOMATED SECURITY ASSESSMENT PIPELINE")
    print("=" * 70)

    def cli_progress_printer(stage: str, message: str):
        timestamp = time.strftime("%H:%M:%S")
        print(f"[{timestamp}] [{stage:<32}] {message}")

    try:
        completed = execute_pipeline(
            assessment_id=assessment_id,
            target=val_result["normalized_url"],
            options=options,
            progress_callback=cli_progress_printer,
        )
    except Exception as e:
        print(f"\n[-] Fatal error during assessment execution: {e}")
        logger.error(f"Pipeline execution fatal error: {e}", exc_info=True)
        return 1

    if args.retest_before and completed.get("status") == "COMPLETED":
        baseline = db_manager.get_assessment(args.retest_before)
        current = db_manager.get_assessment(assessment_id)
        if not baseline or not current:
            print("[-] Retest report unavailable: baseline or completed retest record is missing.")
            return 1
        try:
            comparison = compare_retest_assessments(
                baseline,
                current,
                db_manager.get_findings(args.retest_before),
                db_manager.get_findings(assessment_id),
                db_manager.get_module_results(assessment_id),
            )
            retest_path = generate_retest_report_pdf(comparison, baseline, current)
            print(f"[+] Retest Report PDF generated: {retest_path}")
        except ValueError as exc:
            print(f"[-] Retest Report unavailable: {exc}")
            return 1

    findings = db_manager.get_findings(assessment_id)

    print("\n" + "=" * 70)
    print("                    ASSESSMENT FINDINGS SUMMARY")
    print("=" * 70)

    if findings:
        for idx, f in enumerate(findings, 1):
            sev = f.get("severity", "INFO")
            print(f"\n[{idx}] [{sev}] {f.get('title')}")
            print(f"    Category : {f.get('category')}")
            if f.get("owasp"):
                print(f"    OWASP    : {f.get('owasp')}")
            if f.get("wstg_id"):
                print(f"    WSTG     : {f.get('wstg_id')}")
            if f.get("cve"):
                print(f"    CVE      : {f.get('cve')}")
            if f.get("cwe"):
                print(f"    CWE      : {f.get('cwe')}")
            if f.get("cvss"):
                print(f"    CVSS     : {f.get('cvss')}")
            if f.get("evidence"):
                ev_snippet = str(f.get("evidence")).replace("\n", " ")[:100]
                print(f"    Evidence : {ev_snippet}...")
            print(f"    Remedy   : {f.get('recommendation')}")
    else:
        print("\n[+] No security vulnerabilities or misconfigurations identified.")

    # Export generation
    if args.json:
        j_path = export_assessment_json(completed, findings)
        print(f"\n[+] JSON Export generated: {j_path}")
    if args.csv:
        c_path = export_assessment_csv(completed, findings)
        print(f"[+] CSV Export generated: {c_path}")
    if args.sarif:
        s_path = export_assessment_sarif(completed, findings)
        print(f"[+] SARIF v2.1.0 Export generated: {s_path}")

    base_proto = "http"
    base_host = "127.0.0.1"
    base_port = config.FLASK_PORT

    print("\n" + "=" * 70)
    print("                      FINAL SECURITY METRICS")
    print("=" * 70)
    print(f"  Assessment ID       : {assessment_id}")
    print(f"  Target Canonical URL: {completed.get('normalized_url')}")
    print(f"  Overall Risk Level  : {completed.get('risk_level')}")
    sec_score_disp = completed.get("security_score")
    coverage_disp = completed.get("assessment_coverage")
    print(f"  Security Score      : {sec_score_disp if sec_score_disp is not None else 'N/A'} / 100")
    print(f"  Assessment Coverage : {coverage_disp if coverage_disp is not None else 'N/A'}%")
    print(f"  Total Findings      : {completed.get('total_findings')} (Crit: {completed.get('critical_count')}, High: {completed.get('high_count')}, Med: {completed.get('medium_count')}, Low: {completed.get('low_count')}, Info: {completed.get('info_count')})")
    if completed.get("report_path"):
        print(f"  PDF Report Path     : {completed.get('report_path')}")
    print("=" * 70)
    print("\n[+] Direct Dashboard Links:")
    print(f"  -> View Assessment Online : {base_proto}://{base_host}:{base_port}/assessment/{assessment_id}")
    print(f"  -> Direct PDF Download    : {base_proto}://{base_host}:{base_port}/assessment/{assessment_id}/report")
    print(f"  -> Launchpad Web UI       : {base_proto}://{base_host}:{base_port}")
    print("=" * 70)

    # CI/CD Gate Evaluation
    if args.ci:
        crit_count = completed.get("critical_count", 0)
        sec_score = float(completed.get("security_score") or 0.0)
        if crit_count > 0:
            print(f"\n[!] CI/CD GATE FAILED: Found {crit_count} CRITICAL vulnerabilities.")
            return 2
        if sec_score < args.min_score:
            print(f"\n[!] CI/CD GATE FAILED: Security score ({sec_score}) is below threshold ({args.min_score}).")
            return 2
        print(f"\n[+] CI/CD GATE PASSED: Security score {sec_score} meets threshold (>= {args.min_score}) with 0 criticals.")

    print("\n[+] Assessment lifecycle completed successfully.\n")
    return 0


def run_cli_comparison(scan_a: str, scan_b: str) -> int:
    """Execute CLI comparison between two assessments."""
    print(BANNER)
    print(f"[*] Comparing Assessment #{scan_a[:8]} with Assessment #{scan_b[:8]}...")
    diff = compare_assessments(scan_a, scan_b)
    if "error" in diff:
        print(f"[-] Comparison Error: {diff['error']}")
        return 1

    print("\n" + "=" * 70)
    print("                    SECURITY POSTURE COMPARISON DIFF")
    print("=" * 70)
    print(f"  Target                 : {diff.get('target')}")
    print(f"  Previous Score         : {diff.get('previous_score')} / 100")
    print(f"  Current Score          : {diff.get('current_score')} / 100")
    print(f"  Score Delta            : {'+' if diff.get('score_delta', 0) > 0 else ''}{diff.get('score_delta')}")
    print(f"  New Findings           : {len(diff.get('new_findings', []))}")
    print(f"  Resolved Findings      : {len(diff.get('resolved_findings', []))}")
    print(f"  Unchanged Findings     : {len(diff.get('unchanged_findings', []))}")
    print(f"  Regressed / Escalated  : {len(diff.get('regressed_findings', []))}")
    print("=" * 70 + "\n")
    return 0


def main() -> int:
    """CLI entry point."""
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    args = parse_arguments()
    log_level = "DEBUG" if args.verbose else config.LOG_LEVEL
    logger = setup_logger("web_vapt_cli", level=log_level)

    if args.compare:
        return run_cli_comparison(args.compare[0], args.compare[1])

    if args.retest_before:
        if not args.authorize:
            print("[-] Retest requires --authorize for explicit permission confirmation.")
            return 2
        baseline = db_manager.get_assessment(args.retest_before)
        if not baseline or str(baseline.get("status", "")).upper() != "COMPLETED":
            print("[-] Retest baseline must be an existing completed assessment.")
            return 1
        baseline_target = str(baseline.get("normalized_url") or baseline.get("target") or "")
        if args.target:
            supplied = validate_target(args.target, check_dns=False)
            if not supplied.get("is_valid") or supplied.get("normalized_url") != baseline_target:
                print("[-] Retest target must match the baseline assessment.")
                return 1
        args.target = baseline_target

    # If --server or --web is explicitly supplied, or if no target is provided, launch web dashboard
    if args.server or (not args.target and len(sys.argv) == 1):
        scheme = "https" if args.https else "http"
        url = f"{scheme}://{args.host}:{args.port}"
        
        print(BANNER)
        print("=" * 70)
        print("                 STARTING WEB VAPT DASHBOARD SERVER")
        print("=" * 70)
        print(f"\n  [+] Local Web URL    : {url}")
        print(f"  [+] Network Access   : {scheme}://localhost:{args.port}")
        print(f"  [+] Mode             : {'HTTPS (SSL/TLS Enabled)' if args.https else 'HTTP'}")
        print(f"  [+] Database Path    : {config.DATABASE_PATH}")
        print(f"  [+] Reports Directory: {config.REPORTS_DIR}")
        print("\n  [*] Press Ctrl+C to stop the server.")
        print("=" * 70 + "\n")

        from app import create_app
        flask_app = create_app()

        if args.https:
            flask_app.run(host=args.host, port=args.port, debug=config.FLASK_DEBUG, ssl_context="adhoc")
        else:
            flask_app.run(host=args.host, port=args.port, debug=config.FLASK_DEBUG)
        return 0

    if args.target:
        return run_cli_assessment(args, logger)

    print(BANNER)
    print("Error: No target or valid command specified.")
    print("\nUsage examples:")
    print("  python run.py --server            (Launch Web UI at http://127.0.0.1:5000)")
    print("  python run.py --server --https    (Launch Web UI with HTTPS at https://127.0.0.1:5000)")
    print("  python run.py --target https://example.com --full")
    print("  python run.py --target https://example.com --json --csv --sarif --pdf")
    print("\nRun 'python run.py --help' for full options.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
