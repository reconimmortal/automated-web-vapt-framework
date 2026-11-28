"""Redact credentials and token-like values before persistence or logging."""

from __future__ import annotations

import json
import re
from typing import Any

_VALUE_PATTERN = re.compile(
    r"(?i)(\b(?:authorization|proxy-authorization|cookie|set-cookie|"
    r"x-api-key|api[_-]?key|access[_-]?token|refresh[_-]?token|"
    r"password|passwd|secret|client_secret|session(?:id)?|csrf(?:token)?)\b"
    r"\s*[:=]\s*)([^;\s,]+(?:\s+[^;\s,]+)?)"
)
_AUTH_SCHEME_PATTERN = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9+/=_\-.]+")
_URL_CREDENTIAL_PATTERN = re.compile(r"(?i)(https?://)[^/@\s]+@")
_QUERY_PATTERN = re.compile(
    r"(?i)([?&](?:access[_-]?token|refresh[_-]?token|token|api[_-]?key|"
    r"key|password|passwd|secret|session(?:id)?|auth)=)[^&#\s]+"
)


def redact_sensitive_data(value: Any) -> str:
    """Return a safe string representation with credential values removed."""
    text = str(value)
    text = _AUTH_SCHEME_PATTERN.sub(r"\1 [REDACTED]", text)
    text = _URL_CREDENTIAL_PATTERN.sub(r"\1[REDACTED]@", text)
    text = _VALUE_PATTERN.sub(r"\1[REDACTED]", text)
    return _QUERY_PATTERN.sub(r"\1[REDACTED]", text)


def redact_json(value: Any) -> Any:
    """Recursively redact strings in structured logs and persisted module data."""
    if isinstance(value, dict):
        return {key: redact_json(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_json(item) for item in value]
    if isinstance(value, tuple):
        return [redact_json(item) for item in value]
    if isinstance(value, str):
        return redact_sensitive_data(value)
    return value


def safe_json_dumps(value: Any) -> str:
    """Serialize a structure after recursively removing sensitive values."""
    return json.dumps(redact_json(value), ensure_ascii=False)
