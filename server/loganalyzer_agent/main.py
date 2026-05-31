"""LogAnalyzer Agent — application entry point.

This module is intentionally thin: it wires together routes, lifecycle events, and
CORS middleware.  All heavy logic lives in the sub-modules.

Backward-compatibility re-exports
----------------------------------
Tests import symbols directly from this module (``from loganalyzer_agent import main as
loganalyzer_main``).  Every name that a test accesses at module level is re-exported here
so existing test code continues to work without change.
"""

from __future__ import annotations

import asyncio  # re-exported: tests patch loganalyzer_main.asyncio.sleep
import logging

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from prometheus_client import start_http_server

from .config import AGENT_ID, AGENT_VERSION, METRICS_PORT  # noqa: F401 – test compat
from .database import DB_PATH, _init_database  # noqa: F401 – test compat
from .bridge import LOCAL_AGENT_ENABLED  # noqa: F401 – test compat
from .registration import (  # noqa: F401 – test compat
    AGENT_PUBLIC_KEY_B64,
    _register_with_arcp,
    arcp_client,
    heartbeat_task,
)
from .state import (  # noqa: F401 – test compat
    _heartbeat_task,
    _metrics_server_started,
    _startup_completed,
    bridge_access_tokens,
    bridge_sessions,
    local_bridge_jobs,
    peer_agents,
    registration_state,
    task_metrics,
    task_store,
    user_connections,
)
from .tasks import _execute_operation  # noqa: F401 – test compat

from .routes import health, task, connection, local_bridge, agent

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Application factory
# ---------------------------------------------------------------------------

app = FastAPI(title="LogAnalyzer Agent", version=AGENT_VERSION)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Route registration
# ---------------------------------------------------------------------------

app.include_router(health.router)
app.include_router(task.router)
app.include_router(connection.router)
app.include_router(local_bridge.router)
app.include_router(agent.router)

# ---------------------------------------------------------------------------
# Lifecycle events
# ---------------------------------------------------------------------------


@app.on_event("startup")
async def startup_event() -> None:
    import loganalyzer_agent.state as _st

    _init_database()

    if not _st._metrics_server_started:
        start_http_server(METRICS_PORT)
        _st._metrics_server_started = True

    await _register_with_arcp()
    _st._startup_completed = True

    if _st._heartbeat_task is None or _st._heartbeat_task.done():
        _st._heartbeat_task = asyncio.create_task(heartbeat_task())


@app.on_event("shutdown")
async def shutdown_event() -> None:
    import loganalyzer_agent.state as _st

    if _st._heartbeat_task is not None:
        _st._heartbeat_task.cancel()
    await arcp_client.close()
