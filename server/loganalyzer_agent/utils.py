"""Pure utility functions: coercion, sanitization, and time helpers.

No imports from other project modules — importable by any layer.
"""

from __future__ import annotations

import time
from datetime import datetime
from typing import Any, Optional


# ---------------------------------------------------------------------------
# User identity helpers
# ---------------------------------------------------------------------------


def _canonical_user_id(raw_user_id: Any) -> str:
    value = str(raw_user_id or "").strip()
    if not value:
        return "desktop_user"
    if value.startswith("user_"):
        suffix = value[5:].strip()
        return f"user_{suffix}" if suffix else "desktop_user"
    if value.isdigit():
        return f"user_{value}"
    return value


# ---------------------------------------------------------------------------
# Time helpers
# ---------------------------------------------------------------------------


def _utc_epoch() -> int:
    return int(time.time())


def _expires_in(seconds: int) -> int:
    return _utc_epoch() + max(1, int(seconds))


def _now_iso() -> str:
    return datetime.utcnow().isoformat()


# ---------------------------------------------------------------------------
# Platform/arch sanitization
# ---------------------------------------------------------------------------


def _sanitize_os(raw_os: Any) -> str:
    os_name = str(raw_os or "").strip().lower()
    if os_name in {"windows", "win32"}:
        return "windows"
    if os_name in {"linux", "linux2"}:
        return "linux"
    if os_name in {"macos", "darwin", "osx", "mac"}:
        return "macos"
    return "unknown"


def _sanitize_arch(raw_arch: Any) -> str:
    arch = str(raw_arch or "").strip().lower()
    if arch in {"x86_64", "amd64"}:
        return "amd64"
    if arch in {"aarch64", "arm64"}:
        return "arm64"
    return "unknown"


# ---------------------------------------------------------------------------
# Type coercion helpers
# ---------------------------------------------------------------------------


def _coerce_string(value: Any, default: str = "") -> str:
    if isinstance(value, str):
        cleaned = value.strip()
        return cleaned if cleaned else default
    if isinstance(value, (int, float, bool)):
        return str(value)
    return default


def _coerce_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"1", "true", "yes", "on"}:
            return True
        if normalized in {"0", "false", "no", "off"}:
            return False
    return default


def _coerce_int(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(value.strip())
        except (TypeError, ValueError):
            return None
    return None


def _coerce_float(value: Any) -> Optional[float]:
    """Coerce *value* to float, returning None if conversion is not possible."""
    if isinstance(value, bool):
        return float(int(value))
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except (TypeError, ValueError):
            return None
    return None


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------


def _extract_bearer_token(authorization: Optional[str]) -> str:
    if not authorization:
        return ""
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2:
        return ""
    if parts[0].lower() != "bearer":
        return ""
    return parts[1].strip()


# ---------------------------------------------------------------------------
# URL validation
# ---------------------------------------------------------------------------


def _is_valid_http_url(url: str) -> bool:
    """Return True if *url* is a non-empty, well-formed http or https URL."""
    if not url:
        return True  # empty / absent is allowed (caller decides if required)
    try:
        from urllib.parse import urlparse  # noqa: PLC0415

        parsed = urlparse(url)
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False
