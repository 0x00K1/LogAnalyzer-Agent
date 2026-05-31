"""Mutable runtime state for the LogAnalyzer Local Bridge.

Defines the central ``state`` dict, background-task handles, and alert
rate-limiting structures.  All of these are mutable at runtime and may be
patched directly in tests via ``bridge_main.state[...]`` or
``monkeypatch.setattr(bridge_main, "_poll_task", ...)``.
"""

from __future__ import annotations

import asyncio
from collections import deque
from typing import Any, Deque, Dict, Optional

from .config import DEFAULT_HOST, DEFAULT_PORT, DEFAULT_ALLOWED_ROOTS, REMOTE_ENABLED

# ── Background task handles ───────────────────────────────────────────────────
_poll_task: Optional[asyncio.Task] = None
_collector_task: Optional[asyncio.Task] = None
_schedule_task: Optional[asyncio.Task] = None
_watchdog_observer: Any = None

# ── Alert rate-limiting structures ────────────────────────────────────────────
_alert_lock = asyncio.Lock()
_rate_limit_window: Deque[float] = deque()
_alert_groups: Dict[str, Dict[str, Any]] = {}
_watchdog_dirty_sources: Dict[str, float] = {}

# ── Central mutable state dict ────────────────────────────────────────────────
state: Dict[str, Any] = {
    "server_base_url": "",
    "bridge_access_token": "",
    "user_id": "",
    "user_endpoint": "",
    "auth_key": "",
    "bridge_endpoint": f"http://{DEFAULT_HOST}:{DEFAULT_PORT}",
    "last_poll_at": None,
    "allowed_roots": list(DEFAULT_ALLOWED_ROOTS),
    "remote_enabled": REMOTE_ENABLED,
    "collection_enabled": False,
    "last_collection_at": None,
    "last_schedule_tick_at": None,
    "local_api_token": "",
    "watch_mode": "polling",
}
