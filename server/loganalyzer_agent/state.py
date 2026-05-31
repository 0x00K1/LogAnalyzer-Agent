"""Mutable runtime state, async locks, and lifecycle flags shared across the agent.

All in-memory stores live here so they can be imported and mutated
from any module without circular dependencies.
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any, Dict, Optional

from prometheus_client import Counter


# ---------------------------------------------------------------------------
# Registration and ARCP state
# ---------------------------------------------------------------------------

registration_state: Dict[str, Any] = {
    "registered": False,
    "last_registration_error": None,
    "access_token_present": False,
    "last_registration_at": None,
}

# ---------------------------------------------------------------------------
# Task performance metrics
# ---------------------------------------------------------------------------

task_metrics: Dict[str, Any] = {
    "total_tasks": 0,
    "successful_tasks": 0,
    "failed_tasks": 0,
    "log_records_processed": 0,
    "total_exec_time_seconds": 0.0,
}

# Prometheus counter shared across all route modules.
requests_counter: Counter = Counter(
    "agent_requests_total", "Total requests received by agent"
)

# ---------------------------------------------------------------------------
# In-memory stores
# ---------------------------------------------------------------------------

task_store: Dict[str, Dict[str, Any]] = {}
async_task_handles: Dict[str, "asyncio.Task[Any]"] = {}
user_connections: Dict[str, Dict[str, Any]] = {}
local_bridge_jobs: Dict[str, Dict[str, Any]] = {}
bridge_sessions: Dict[str, Dict[str, Any]] = {}
bridge_access_tokens: Dict[str, Dict[str, Any]] = {}
peer_agents: Dict[str, Dict[str, Any]] = {}

# ---------------------------------------------------------------------------
# Async locks
# ---------------------------------------------------------------------------

_registration_lock: asyncio.Lock = asyncio.Lock()
_task_lock: asyncio.Lock = asyncio.Lock()
_connection_lock: asyncio.Lock = asyncio.Lock()
_local_job_lock: asyncio.Lock = asyncio.Lock()

# ---------------------------------------------------------------------------
# Lifecycle flags and timing
# ---------------------------------------------------------------------------

_startup_completed: bool = False
_start_time: datetime = datetime.utcnow()
_heartbeat_task: Optional[asyncio.Task] = None  # type: ignore[type-arg]
_metrics_server_started: bool = False


def get_uptime_seconds() -> float:
    """Return agent uptime in seconds."""
    return (datetime.utcnow() - _start_time).total_seconds()
