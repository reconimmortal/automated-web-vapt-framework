"""Custom Exception hierarchy for the Web VAPT Framework."""

from __future__ import annotations


class VAPTError(Exception):
    """Base exception for all Web VAPT Framework operational errors."""

    pass


class TargetValidationError(VAPTError):
    """Raised when a target format, scheme, or hostname fails syntax or resolution validation."""

    pass


class ScopeViolationError(VAPTError):
    """Raised when a target or action violates defined assessment scope boundaries."""

    pass


class ScanStoppedError(VAPTError):
    """Raised when an operator requests that an active scan stop."""



class ModuleExecutionError(VAPTError):
    """Raised when an assessment module fails unexpectedly during execution."""

    pass


class DatabaseError(VAPTError):
    """Raised when a database connection, schema migration, or query persistence fails."""

    pass


class ReportGenerationError(VAPTError):
    """Raised when an export or PDF/SARIF report generation process fails."""

    pass


class ConfigurationError(VAPTError):
    """Raised when an invalid environment variable or framework setting is supplied."""

    pass
