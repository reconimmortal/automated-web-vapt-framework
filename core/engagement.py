"""Engagement validation and request-time scope enforcement."""

from __future__ import annotations

import ipaddress
import threading
import time
from contextlib import contextmanager
from datetime import date, datetime, time as datetime_time, timezone
from typing import Any, Dict, Iterable, Iterator, Optional, Tuple
from urllib.parse import urlparse

from core.exceptions import ScopeViolationError, ScanStoppedError

_ACTIVE = threading.local()
_RATE_LOCK = threading.Lock()
_RATE_NEXT: Dict[str, float] = {}


def _items(value: Any) -> list[str]:
    if isinstance(value, str):
        values: Iterable[Any] = value.replace(",", "\n").splitlines()
    elif isinstance(value, (list, tuple, set)):
        values = value
    else:
        values = []
    return [str(item).strip().lower().rstrip(".") for item in values if str(item).strip()]


def _parse_utc_date(value: Any, *, end: bool = False) -> Optional[datetime]:
    if not value:
        return None
    try:
        parsed_date = date.fromisoformat(str(value))
    except ValueError:
        return None
    bound = datetime_time.max if end else datetime_time.min
    return datetime.combine(parsed_date, bound, tzinfo=timezone.utc)


def host_is_in_scope(host: str, profile: Dict[str, Any]) -> bool:
    hostname = (host or "").strip().lower().rstrip(".")
    if not hostname:
        return False

    out_of_scope = _items(profile.get("out_of_scope"))

    def matches(entry: str, candidate: str, *, include_subdomains: bool = False) -> bool:
        if entry.startswith("*."):
            domain = entry[2:]
            return candidate.endswith("." + domain) and candidate != domain
        return candidate == entry or (include_subdomains and candidate.endswith("." + entry))

    if any(matches(item, hostname, include_subdomains=True) for item in out_of_scope):
        return False

    try:
        address = ipaddress.ip_address(hostname)
        return hostname in _items(profile.get("in_scope_ips"))
    except ValueError:
        pass

    return any(matches(item, hostname) for item in _items(profile.get("in_scope_domains")))


def validate_engagement_profile(
    profile: Dict[str, Any],
    target: str,
    now: Optional[datetime] = None,
) -> Tuple[bool, str]:
    """Validate profile completeness, authorization dates, and target scope."""
    if not isinstance(profile, dict):
        return False, "An engagement profile is required before scanning."

    kind = str(profile.get("type") or "").strip()
    if kind not in ("Client engagement", "Bug bounty"):
        return False, "Engagement type must be Client engagement or Bug bounty."
    if not str(profile.get("name") or "").strip():
        return False, "Client or program name is required."
    if not str(profile.get("operator") or "").strip():
        return False, "Operator name is required for the scan audit log."
    if not _items(profile.get("in_scope_domains")) and not _items(profile.get("in_scope_ips")):
        return False, "At least one in-scope domain or IP from the written authorization or program policy is required."
    if kind == "Client engagement" and not str(profile.get("authorization_reference") or "").strip():
        return False, "Written-authorization reference is required for client engagements."
    if kind == "Bug bounty" and not str(profile.get("policy_reference") or "").strip():
        return False, "Bug bounty program policy reference is required."

    start = _parse_utc_date(profile.get("window_start"))
    end = _parse_utc_date(profile.get("window_end"), end=True)
    if not start or not end:
        return False, "Testing window start and end dates are required in YYYY-MM-DD format."
    if start > end:
        return False, "Testing window start date must be on or before its end date."

    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    if current < start or current > end:
        return False, "Scan refused: the current time is outside the authorized testing window."

    try:
        rate = float(profile.get("request_rate_limit", 0.2 if kind == "Bug bounty" else 1.0))
    except (TypeError, ValueError):
        return False, "Request rate limit must be a positive number of requests per second."
    if rate <= 0:
        return False, "Request rate limit must be a positive number of requests per second."

    parsed = urlparse(target if "://" in target else f"https://{target}")
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not host_is_in_scope(hostname, profile):
        return False, f"Scan refused: target '{hostname or target}' is not in the engagement's in-scope list or is explicitly out of scope."
    return True, "Target is in scope and the testing window is active."


@contextmanager
def request_scope(profile: Optional[Dict[str, Any]], stop_event: Optional[threading.Event] = None) -> Iterator[None]:
    previous_profile = getattr(_ACTIVE, "profile", None)
    previous_event = getattr(_ACTIVE, "stop_event", None)
    _ACTIVE.profile = profile
    _ACTIVE.stop_event = stop_event
    try:
        yield
    finally:
        _ACTIVE.profile = previous_profile
        _ACTIVE.stop_event = previous_event


def active_request_context() -> Tuple[Optional[Dict[str, Any]], Optional[threading.Event]]:
    return getattr(_ACTIVE, "profile", None), getattr(_ACTIVE, "stop_event", None)


def guard_request(url: str, profile: Optional[Dict[str, Any]], stop_event: Optional[threading.Event]) -> None:
    if stop_event and stop_event.is_set():
        raise ScanStoppedError("Scan stop requested by operator.")
    if profile:
        valid, reason = validate_engagement_profile(profile, url)
        if not valid:
            raise ScopeViolationError(reason)


def wait_for_request(profile: Optional[Dict[str, Any]], stop_event: Optional[threading.Event] = None) -> None:
    if not profile:
        return
    try:
        rate = float(profile.get("request_rate_limit", 0.2 if profile.get("type") == "Bug bounty" else 1.0))
    except (TypeError, ValueError):
        raise ScopeViolationError("Invalid request rate limit in engagement profile.")
    if rate <= 0:
        raise ScopeViolationError("Invalid request rate limit in engagement profile.")

    key = str(profile.get("assessment_id") or profile.get("id") or profile.get("name"))
    interval = 1.0 / rate
    while True:
        if stop_event and stop_event.is_set():
            raise ScanStoppedError("Scan stop requested by operator.")
        with _RATE_LOCK:
            now = time.monotonic()
            next_allowed = _RATE_NEXT.get(key, now)
            if now >= next_allowed:
                _RATE_NEXT[key] = now + interval
                return
            delay = next_allowed - now
        time.sleep(min(delay, 0.1))
