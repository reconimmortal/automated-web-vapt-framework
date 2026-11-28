"""Canonical data structures, enums, and domain models for Web VAPT Framework."""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set


class Severity(str, Enum):
    """Vulnerability severity levels matching standard CVSS qualitative taxonomy."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Confidence(str, Enum):
    """Detection confidence rating for false-positive reduction."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ModuleStatus(str, Enum):
    """Centralized module execution states."""

    SUCCESS = "SUCCESS"
    WARNING = "WARNING"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"
    SKIPPED = "SKIPPED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class FindingType(str, Enum):
    """Classification of assessment finding nature."""

    VULNERABILITY = "VULNERABILITY"
    MISCONFIGURATION = "MISCONFIGURATION"
    SECURITY_CONTROL_GAP = "SECURITY_CONTROL_GAP"
    OBSERVATION = "OBSERVATION"
    INFORMATIONAL = "INFORMATIONAL"
    INCONCLUSIVE = "INCONCLUSIVE"


class FindingStatus(str, Enum):
    """Validation lifecycle and operational status of a finding."""

    CONFIRMED = "CONFIRMED"
    OBSERVED = "OBSERVED"
    UNVERIFIED = "UNVERIFIED"
    POTENTIAL = "POTENTIAL"
    INCONCLUSIVE = "INCONCLUSIVE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    SUPPRESSED = "SUPPRESSED"
    ERROR = "ERROR"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class FindingScope(str, Enum):
    """Scope boundary for domain and infrastructure attribution."""

    TARGET_DOMAIN = "TARGET_DOMAIN"
    PARENT_DOMAIN = "PARENT_DOMAIN"
    SUBDOMAIN = "SUBDOMAIN"
    IP_ADDRESS = "IP_ADDRESS"
    API = "API"
    URL = "URL"
    PLATFORM_DOMAIN = "PLATFORM_DOMAIN"
    THIRD_PARTY_DOMAIN = "THIRD_PARTY_DOMAIN"
    EXTERNAL_INFRASTRUCTURE = "EXTERNAL_INFRASTRUCTURE"


class HeaderStatus(str, Enum):
    """Evaluation status for HTTP security headers."""

    PRESENT = "PRESENT"
    MISSING = "MISSING"
    INVALID = "INVALID"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNVERIFIED = "UNVERIFIED"


class AuthorizationStatus(str, Enum):
    """Target authorization status lifecycle."""

    PENDING = "PENDING"
    AUTHORIZED = "AUTHORIZED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


class ScanProfile(str, Enum):
    """Standardized safe assessment scan profiles."""

    QUICK = "QUICK"
    STANDARD = "STANDARD"
    DEEP = "DEEP"
    API = "API"
    AUTHENTICATED = "AUTHENTICATED"
    MONITORING = "MONITORING"


class RemediationStatus(str, Enum):
    """Lifecycle state of vulnerability remediation."""

    OPEN = "OPEN"
    ASSIGNED = "ASSIGNED"
    IN_PROGRESS = "IN_PROGRESS"
    FIXED = "FIXED"
    RETEST_REQUIRED = "RETEST_REQUIRED"
    VERIFIED = "VERIFIED"
    CLOSED = "CLOSED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    RESOLVED = "RESOLVED"
    RETESTED = "RETESTED"
    ACCEPTED_RISK = "ACCEPTED_RISK"


class Category(str, Enum):
    """Assessment finding categories."""

    RECONNAISSANCE = "Reconnaissance"
    NETWORK_SECURITY = "Network Security"
    SSL_TLS = "SSL/TLS Configuration"
    SECURITY_HEADERS = "Security Headers"
    COOKIE_SECURITY = "Cookie Security"
    HTTP_METHODS = "HTTP Method Security"
    CONTENT_DISCOVERY = "Content & Directory Discovery"
    AUTHENTICATION = "Authentication & Access Control"
    INJECTION = "Injection Flaws"
    INFORMATION_DISCLOSURE = "Information Disclosure"
    SECURITY_MISCONFIGURATION = "Security Misconfiguration"
    THREAT_INTELLIGENCE = "Threat Intelligence"
    API_SECURITY = "API & GraphQL Security"
    VULNERABILITY = "Vulnerability Probe"
    EMAIL_SECURITY = "Email & Domain Security"


@dataclass
class TargetInfo:
    """Canonical representation of an assessment target."""

    raw_target: str
    normalized_url: str
    scheme: str
    hostname: str
    port: int
    path: str = "/"
    ip_address: Optional[str] = None
    is_ip: bool = False
    is_ipv6: bool = False
    is_resolvable: bool = False
    apex_domain: Optional[str] = None
    target_type: str = "URL"
    scope: str = FindingScope.TARGET_DOMAIN.value
    target_id: Optional[str] = None
    is_valid: bool = True
    reason: Optional[str] = None
    authorization_id: Optional[str] = None
    project_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert to standard dictionary."""
        return asdict(self)


@dataclass
class Finding:
    """Standardized finding data structure generated across all assessment modules."""

    title: str
    severity: str
    category: str
    description: str
    evidence: str
    recommendation: str
    finding_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    url_checked: Optional[str] = None
    confidence_level: str = "Informational"
    false_positive_notes: str = "Validate the observation against application behavior and deployment context."
    finding_type: str = FindingType.VULNERABILITY.value
    classification: str = FindingType.VULNERABILITY.value
    verification_status: str = FindingStatus.CONFIRMED.value
    owasp: Optional[str] = None
    owasp_id: Optional[str] = None
    owasp_name: Optional[str] = None
    owasp_version: str = "2025"
    wstg_id: Optional[str] = None
    cwe: Optional[str] = None
    cve: Optional[str] = None
    cpe: Optional[str] = None
    cvss: Optional[float] = None
    cvss_vector: Optional[str] = None
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    cisa_kev: bool = False
    confidence: str = Confidence.HIGH.value
    impact: Optional[str] = None
    status: str = FindingStatus.CONFIRMED.value
    scope: str = FindingScope.TARGET_DOMAIN.value
    security_control: Optional[str] = None
    validated: bool = True
    remediation_effort: str = "LOW"  # LOW, MEDIUM, HIGH
    remediation_status: str = RemediationStatus.OPEN.value
    remediation_notes: Optional[str] = None
    target: Optional[str] = None
    affected_component: Optional[str] = None
    fingerprint: Optional[str] = None
    source_modules: List[str] = field(default_factory=list)
    first_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def __post_init__(self):
        if not self.fingerprint:
            self.fingerprint = self.compute_fingerprint()
        if not self.classification:
            self.classification = self.finding_type
        if not self.verification_status:
            self.verification_status = self.status

    def compute_fingerprint(self) -> str:
        """Generate a deterministic fingerprint hash for deduplication."""
        from core.deduplication import generate_finding_fingerprint
        return generate_finding_fingerprint({
            "target": self.target,
            "title": self.title,
            "category": self.category,
            "affected_component": self.affected_component,
        })

    def to_dict(self) -> Dict[str, Any]:
        """Convert finding dataclass to dictionary."""
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> Finding:
        """Create finding instance safely from dictionary."""
        valid_fields = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**valid_fields)


@dataclass
class ModuleResult:
    """Standard execution result returned by all assessment modules."""

    success: bool
    module_name: str
    target: str
    status: str = ModuleStatus.SUCCESS.value
    data: Dict[str, Any] = field(default_factory=dict)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    execution_time_seconds: float = 0.0
    start_time: Optional[str] = None
    end_time: Optional[str] = None

    def __post_init__(self):
        if not self.status:
            if not self.success and not self.data:
                self.status = ModuleStatus.FAILED.value
            elif self.errors or not self.success:
                self.status = ModuleStatus.WARNING.value
            else:
                self.status = ModuleStatus.SUCCESS.value

    def to_dict(self) -> Dict[str, Any]:
        """Convert module result dataclass to dictionary."""
        return asdict(self)


@dataclass
class RiskProfile:
    """Calculated risk posture and security metrics for an assessment."""

    deduplicated_findings: List[Dict[str, Any]]
    in_scope_findings: List[Dict[str, Any]]
    total_findings: int
    in_scope_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    out_of_scope_count: int
    inconclusive_count: int
    unverified_count: int = 0
    suppressed_count: int = 0
    risk_score: float = 0.0
    security_score: float = 100.0
    assessment_coverage: float = 100.0
    assessment_status: str = "COMPLETED"
    risk_level: str = "INFO"
    finding_counts: Dict[str, int] = field(default_factory=dict)
    level: str = "INFO"
    score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FindingSummary:
    """Canonical summary of finding counts across the platform."""

    total_findings: int = 0
    confirmed_count: int = 0
    inconclusive_count: int = 0
    out_of_scope_count: int = 0
    unverified_count: int = 0
    suppressed_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0

    def to_dict(self) -> Dict[str, int]:
        return asdict(self)


@dataclass
class AttackSurface:
    """Structured representation of the exposed external attack surface."""

    target: str
    domains: List[str] = field(default_factory=list)
    subdomains: List[str] = field(default_factory=list)
    ip_addresses: List[str] = field(default_factory=list)
    open_ports: List[Dict[str, Any]] = field(default_factory=list)
    services: List[Dict[str, Any]] = field(default_factory=list)
    technologies: List[Dict[str, Any]] = field(default_factory=list)
    apis: List[Dict[str, Any]] = field(default_factory=list)
    endpoints: List[str] = field(default_factory=list)
    total_nodes: int = 0
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanComparison:
    """Diff and evolution between two assessments."""

    base_assessment_id: str
    comparison_assessment_id: str
    target: str
    new_findings: List[Dict[str, Any]] = field(default_factory=list)
    resolved_findings: List[Dict[str, Any]] = field(default_factory=list)
    unchanged_findings: List[Dict[str, Any]] = field(default_factory=list)
    regressed_findings: List[Dict[str, Any]] = field(default_factory=list)
    changed_severity: List[Dict[str, Any]] = field(default_factory=list)
    score_delta: float = 0.0
    previous_score: float = 100.0
    current_score: float = 100.0
    posture_improved: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CVEEntry:
    """Structured CVE match correlation record with CVSS, EPSS and CISA KEV."""

    cve_id: str
    product: str
    version: str
    cvss_score: float
    severity: str
    summary: str
    match_confidence: str  # CONFIRMED_MATCH, POSSIBLE_MATCH, NO_MATCH, INSUFFICIENT_VERSION_EVIDENCE
    cpe: Optional[str] = None
    cvss_vector: Optional[str] = None
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    cisa_kev: bool = False
    reference_url: Optional[str] = None
    remediation: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AuthorizationRecord:
    """Structured target authorization record."""

    authorization_id: str
    target: str
    scope: str
    authorized_by: str
    status: str = AuthorizationStatus.AUTHORIZED.value
    client_id: Optional[str] = None
    project_id: Optional[str] = None
    start_date: Optional[str] = None
    end_date: Optional[str] = None
    allowed_ports: Optional[str] = None
    notes: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ClientRecord:
    """Client / Customer entity record."""

    id: str
    name: str
    organization: str
    contact_email: Optional[str] = None
    notes: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ProjectRecord:
    """Assessment project grouping entity record."""

    id: str
    client_id: str
    name: str
    description: Optional[str] = None
    status: str = "ACTIVE"
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RetestRecord:
    """Retest execution record for verifying remediation."""

    id: str
    finding_fingerprint: str
    assessment_id: str
    retest_date: str
    status: str  # RESOLVED, STILL_PRESENT, CHANGED
    previous_evidence: str
    new_evidence: str
    notes: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

