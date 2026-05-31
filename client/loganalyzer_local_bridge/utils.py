"""Pure utility helpers for the LogAnalyzer Local Bridge.

None of these functions have side-effects or external I/O.
"""

from __future__ import annotations

import os
import platform
from datetime import datetime
from pathlib import Path
from typing import Any, List

from .config import DEFAULT_ALLOWED_ROOTS
from .state import state


def _normalize_path(path_value: Any) -> str:
    text = str(path_value or "").strip()
    if not text:
        return ""
    try:
        return str(Path(text).expanduser().resolve(strict=False))
    except Exception:
        return str(Path(text).expanduser())


def _parse_allowed_roots(raw_value: Any) -> List[str]:
    roots: List[str] = []
    if isinstance(raw_value, list):
        items = raw_value
    else:
        items = str(raw_value or "").split(",")
    for item in items:
        normalized = _normalize_path(item)
        if normalized and normalized not in roots:
            roots.append(normalized)
    return roots


def _now_iso() -> str:
    return datetime.utcnow().isoformat()


def _canonical_user_id(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if text.startswith("user_"):
        return text
    if text.isdigit():
        return f"user_{text}"
    return text


def _current_os() -> str:
    if os.name == "nt":
        return "windows"
    sys_name = platform.system().strip().lower()
    if sys_name == "darwin":
        return "macos"
    if sys_name == "linux":
        return "linux"
    return "unknown"


def _current_arch() -> str:
    machine = platform.machine().lower()
    if machine in {"x86_64", "amd64"}:
        return "amd64"
    if machine in {"aarch64", "arm64"}:
        return "arm64"
    return "unknown"


def _merge_allowed_roots(extra_roots: Any = None) -> List[str]:
    merged: List[str] = []
    for candidate in (
        DEFAULT_ALLOWED_ROOTS,
        state.get("allowed_roots", []),
        _parse_allowed_roots(extra_roots),
    ):
        for root in candidate:
            normalized = _normalize_path(root)
            if normalized and normalized not in merged:
                merged.append(normalized)
    return merged
