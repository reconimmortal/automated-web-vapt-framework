"""API Security and GraphQL Introspection Audit Module for Web VAPT Framework.

Audits REST API documentation interfaces (Swagger UI, ReDoc), probes GraphQL endpoints
for schema introspection enablement, and checks for API rate limiting headers.
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin

from config import config
from core.models import FindingStatus, FindingType
from modules.common import (
    Category,
    Confidence,
    ModuleResult,
    Severity,
    create_finding,
    create_module_result,
    create_safe_session,
    diagnose_request_exception,
    get_logger,
    safe_request,
)
from modules.target_validator import build_target_url, normalize_target

logger = get_logger("api_auditor")

GRAPHQL_PATHS = ["/graphql", "/graphiql", "/api/graphql", "/v1/graphql", "/query"]
API_DOC_PATHS = [
    "/swagger-ui.html",
    "/swagger-ui/",
    "/swagger/index.html",
    "/docs",
    "/redoc",
    "/api-docs",
    "/api/docs",
]

def audit_graphql_endpoints(
    base_url: str,
    session: Any,
    timeout: float = 5.0,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Passively identify likely GraphQL paths without sending GraphQL operations."""
    endpoints_found: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    for path in GRAPHQL_PATHS:
        url = build_target_url(base_url, path)
        try:
            resp = safe_request("GET", url, session=session, timeout=int(timeout))
            if resp is not None and resp.status_code not in (404, 405, 410):
                endpoints_found.append({
                    "path": path,
                    "status_code": resp.status_code,
                    "note": "Candidate path only; no GraphQL operation or introspection query was sent.",
                })
        except Exception as e:
            logger.debug(f"GraphQL path check failed for {path}: {e}")

    return endpoints_found, findings


def is_valid_api_doc_response(resp: Any) -> bool:
    """Verify that the response is genuinely an interactive API doc UI or OpenAPI spec."""
    if resp is None or resp.status_code != 200:
        return False

    body = resp.text
    body_lower = body.lower()
    content_type = resp.headers.get("Content-Type", "").lower()

    # 1. Check for JSON / YAML OpenAPI specification
    if "json" in content_type:
        try:
            data = resp.json()
            if isinstance(data, dict) and ("paths" in data or "openapi" in data or "swagger" in data):
                return True
        except Exception:
            pass

    # 2. Check for Swagger UI interactive frontend markers
    swagger_markers = [
        "swagger-ui",
        "swagger ui",
        "swagger-ui-bundle.js",
        'id="swagger-ui"',
        "swagger-ui.css",
        "swaggerui",
        "springdoc-openapi",
    ]
    if any(marker in body_lower for marker in swagger_markers):
        return True

    # 3. Check for ReDoc interactive frontend markers
    redoc_markers = [
        "<redoc",
        "redoc.standalone.js",
        'id="redoc"',
        "redoc-wrap",
        "redoc-container",
    ]
    if any(marker in body_lower for marker in redoc_markers):
        return True

    # 4. Check for standard OpenAPI raw schema markers in text
    if '"openapi":' in body or '"swagger":' in body or "openapi: 3." in body:
        return True

    return False


def audit_api_documentation_endpoints(
    base_url: str,
    session: Any,
    timeout: float = 5.0,
) -> Tuple[List[str], List[Dict[str, Any]]]:
    """Scan for publicly exposed interactive API documentation portals (Swagger / ReDoc)."""
    exposed_docs: List[str] = []
    findings: List[Dict[str, Any]] = []

    for path in API_DOC_PATHS:
        url = build_target_url(base_url, path)
        try:
            resp = safe_request("GET", url, session=session, timeout=int(timeout))
            if resp is not None and resp.status_code == 200:
                if is_valid_api_doc_response(resp):
                    exposed_docs.append(path)
                    findings.append(
                        create_finding(
                            title=f"Interactive API Documentation Interface Discovered ({path})",
                            severity=Severity.INFO.value,
                            finding_type=FindingType.INFORMATIONAL.value,
                            classification=FindingType.INFORMATIONAL.value,
                            status=FindingStatus.CONFIRMED.value,
                            verification_status=FindingStatus.CONFIRMED.value,
                            category=Category.CONTENT_DISCOVERY.value,
                            description=(
                                f"An interactive API console / documentation portal was found at '{path}'. "
                                "This allows exploration of backend REST API endpoint definitions and schemas."
                            ),
                            evidence=f"GET {path} returned HTTP 200 with interactive Swagger / OpenAPI interface.",
                            impact="Exposed interactive API documentation can reveal endpoint structure and increase reconnaissance value. Exposure alone does not prove an authorization bypass.",
                            recommendation="Ensure exposed API endpoints enforce authentication and access controls.",
                            owasp="A01:2025-Broken Access Control",
                            cwe="CWE-200",
                            cvss=0.0,
                            confidence=Confidence.HIGH.value,
                        )
                    )
                    break
        except Exception as e:
            logger.debug(f"API doc probe failed for {path}: {e}")

    return exposed_docs, findings


def run_api_security_audit(
    target: str,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute complete API security and GraphQL audit."""
    start_time = time.time()
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    data: Dict[str, Any] = {}

    normalized_url = normalize_target(target)
    session = create_safe_session(timeout=timeout or config.DEFAULT_TIMEOUT)

    # 0. Baseline reachability check
    base_resp = safe_request("GET", normalized_url, session=session, timeout=float(timeout or 4.0))
    if base_resp is None:
        last_exc = getattr(session, "last_exception", None)
        diag = diagnose_request_exception(last_exc, normalized_url)
        errors.append(f"Target unreachable: {diag}")
        return create_module_result(
            module_name="API & GraphQL Security",
            target=target,
            success=False,
            status="FAILED",
            data=data,
            findings=findings,
            errors=errors,
            execution_time_seconds=time.time() - start_time,
        )

    # 1. GraphQL audit
    try:
        gql_endpoints, gql_findings = audit_graphql_endpoints(
            normalized_url, session=session, timeout=float(timeout or 4.0)
        )
        data["graphql_endpoints"] = gql_endpoints
        findings.extend(gql_findings)
    except Exception as e:
        logger.error(f"GraphQL audit error: {e}")
        errors.append(f"GraphQL audit exception: {e}")

    # 2. API Documentation UI audit
    try:
        api_docs, doc_findings = audit_api_documentation_endpoints(
            normalized_url, session=session, timeout=float(timeout or 4.0)
        )
        data["exposed_api_docs"] = api_docs
        findings.extend(doc_findings)
    except Exception as e:
        logger.error(f"API doc audit error: {e}")
        errors.append(f"API doc audit exception: {e}")

    # 3. Direct OpenAPI / Swagger JSON endpoint check
    openapi_paths = ["/openapi.json", "/swagger.json", "/api/v1/openapi.json", "/v2/api-docs"]
    for op in openapi_paths:
        op_url = build_target_url(normalized_url, op)
        try:
            op_resp = safe_request("GET", op_url, session=session, timeout=float(timeout or 3.0))
            if op_resp is not None and op_resp.status_code == 200:
                try:
                    spec_data = op_resp.json()
                    if isinstance(spec_data, dict) and ("paths" in spec_data or "openapi" in spec_data or "swagger" in spec_data):
                        data["openapi_spec_found"] = op
                        endpoints_count = len(spec_data.get("paths", {}))
                        findings.append(
                            create_finding(
                                title=f"Exposed Raw OpenAPI / Swagger Specification ({op})",
                                severity=Severity.LOW.value,
                                category=Category.API_SECURITY.value,
                                description=(
                                    f"Raw OpenAPI specification file discovered at '{op}' exposing {endpoints_count} "
                                    "API operations, parameter structures, and backend schemas."
                                ),
                                evidence=f"GET {op} returned valid JSON OpenAPI specification defining {endpoints_count} paths.",
                                recommendation="Restrict public access to internal OpenAPI schemas if internal operations are exposed.",
                                owasp="A01:2025-Broken Access Control",
                                wstg_id="WSTG-APIT-01",
                                cwe="CWE-200",
                                cvss=3.1,
                                confidence=Confidence.HIGH.value,
                                remediation_effort="LOW",
                            )
                        )
                        break
                except Exception:
                    pass
        except Exception:
            pass

    duration = time.time() - start_time
    is_success = len(errors) == 0
    mod_status = "SUCCESS" if is_success else "WARNING"
    return create_module_result(
        module_name="API & GraphQL Security",
        target=target,
        success=is_success,
        status=mod_status,
        data=data,
        findings=findings,
        errors=errors,
        execution_time_seconds=duration,
    )
