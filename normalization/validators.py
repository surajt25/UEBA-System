"""
UEBA-VELOX: Validation and Field Parsing Utilities for Event Normalization.
"""

import ipaddress
import ntpath
import posixpath
from datetime import datetime, timezone
from typing import Any, Optional


def normalize_text(value: Any) -> Optional[str]:
    """Return a stripped non-empty string, or None."""

    if not isinstance(value, str):
        return None

    cleaned = value.strip()
    if not cleaned or cleaned == "-":
        return None

    return cleaned


def normalize_lower(value: Any) -> Optional[str]:
    """Return a casefolded non-empty string, or None."""

    cleaned = normalize_text(value)
    return cleaned.casefold() if cleaned is not None else None


def parse_utc_timestamp(value: Any, field_name: str = "@timestamp") -> datetime:
    """
    Parse an ISO-8601 string or datetime into a timezone-aware UTC datetime.
    Rejects naive timestamps and non-datetime inputs.
    """

    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            raise ValueError(f"Empty timestamp in {field_name}.")
        try:
            parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"Invalid timestamp format in {field_name}.") from exc
    elif isinstance(value, datetime):
        parsed = value
    else:
        raise ValueError(f"{field_name} must be an ISO string or datetime.")

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{field_name} must include timezone information.")

    return parsed.astimezone(timezone.utc)


def parse_int(
    value: Any,
    min_value: Optional[int] = None,
    max_value: Optional[int] = None,
) -> Optional[int]:
    """Parse decimal or hexadecimal integer values safely, returning None on empty/invalid."""

    if isinstance(value, bool) or value is None:
        return None

    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        cleaned = value.strip()
        if not cleaned or cleaned == "-":
            return None
        try:
            base = 16 if cleaned.lower().startswith("0x") else 10
            parsed = int(cleaned, base)
        except ValueError:
            return None
    else:
        return None

    if min_value is not None and parsed < min_value:
        return None
    if max_value is not None and parsed > max_value:
        return None

    return parsed


def normalize_ip(value: Any) -> Optional[str]:
    """Validate and canonicalize an IPv4 or IPv6 address string."""

    cleaned = normalize_text(value)
    if cleaned is None:
        return None

    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def is_internal_ip(ip_value: Optional[str]) -> Optional[bool]:
    """Return True if IP is private/loopback/link-local, False if global, None if invalid."""

    if not ip_value:
        return None

    try:
        addr = ipaddress.ip_address(ip_value)
    except ValueError:
        return None

    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
    )


def split_domain_user(
    raw_user: Any,
    raw_domain: Any = None,
) -> tuple[Optional[str], Optional[str]]:
    """
    Split `DOMAIN\\user` or `user@domain` into `(domain, username)` in lowercase.
    """

    user_str = normalize_lower(raw_user)
    domain_str = normalize_lower(raw_domain)

    if user_str is None:
        return (domain_str, None)

    if "\\" in user_str:
        parsed_domain, parsed_user = user_str.split("\\", 1)
        return (
            domain_str or (parsed_domain or None),
            parsed_user or None,
        )

    if "@" in user_str:
        parsed_user, parsed_domain = user_str.split("@", 1)
        return (
            domain_str or (parsed_domain or None),
            parsed_user or None,
        )

    return (domain_str, user_str)


def extract_basename(path_value: Any) -> Optional[str]:
    """Extract lowercase executable or file basename from Windows or POSIX paths."""

    cleaned = normalize_text(path_value)
    if cleaned is None:
        return None

    if "\\" in cleaned or (len(cleaned) >= 2 and cleaned[1] == ":"):
        base = ntpath.basename(cleaned)
    else:
        base = posixpath.basename(cleaned)

    return base.casefold() if base else None


def normalize_list_of_lower(value: Any) -> tuple[str, ...]:
    """Normalize a string or sequence of strings into a deduplicated lowercase tuple."""

    if isinstance(value, str):
        items = [value]
    elif isinstance(value, (list, tuple, set)):
        items = list(value)
    else:
        return ()

    seen: list[str] = []
    for item in items:
        cleaned = normalize_lower(item)
        if cleaned and cleaned not in seen:
            seen.append(cleaned)

    return tuple(seen)
