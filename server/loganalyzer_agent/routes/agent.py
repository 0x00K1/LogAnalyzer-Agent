"""Agent identity, metrics, heartbeat, and search endpoints.

Endpoints: /info, /metrics, /search/agents,
           /agents/{id}/heartbeat, /agents/{id}/metrics,
           /agents/report-metrics/{id}
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from prometheus_client import generate_latest

from ..config import (
    AGENT_AI_CONTEXT,
    AGENT_CAPABILITIES,
    AGENT_FEATURES,
    AGENT_ID,
    AGENT_TYPE,
    AGENT_VERSION,
)
from ..registration import _current_service_status
from ..state import get_uptime_seconds, requests_counter
from ..utils import _now_iso

router = APIRouter()

_bearer_scheme = HTTPBearer(auto_error=False)


async def _require_bearer(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer_scheme),
) -> str:
    """Raise 401 if no bearer token is present; return the raw token otherwise."""
    if not credentials or not credentials.credentials:
        raise HTTPException(status_code=401, detail="Missing authentication token")
    return credentials.credentials


@router.get("/info")
async def info(_: str = Depends(_require_bearer)) -> Dict[str, Any]:
    requests_counter.inc()
    return {
        "agent_id": AGENT_ID,
        "agent_type": AGENT_TYPE,
        "communication_mode": "hybrid",
        "capabilities": AGENT_CAPABILITIES,
        "features": AGENT_FEATURES,
        "ai_context": AGENT_AI_CONTEXT,
        "status": _current_service_status(),
        "version": AGENT_VERSION,
    }


@router.get("/search/agents")
async def search_agents(query: str = "") -> Dict[str, Any]:
    requests_counter.inc()
    return {
        "agents": [],
        "total_results": 0,
        "query": query,
        "search_type": "local",
        "processing_time": 0.0,
    }


@router.get("/metrics", response_class=PlainTextResponse)
async def metrics() -> str:
    requests_counter.inc()
    return generate_latest().decode("utf-8")


@router.post("/agents/{agent_id}/heartbeat")
async def agent_heartbeat(agent_id: str) -> Dict[str, Any]:
    requests_counter.inc()
    return {
        "agent_id": agent_id,
        "status": "alive",
        "timestamp": _now_iso(),
        "version": AGENT_VERSION,
        "uptime": f"{int(get_uptime_seconds())}s",
        "capabilities": AGENT_CAPABILITIES,
        "features": AGENT_FEATURES,
    }


@router.post("/agents/{agent_id}/metrics")
async def agent_metrics(
    agent_id: str,
    _: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    requests_counter.inc()
    return {
        "status": "received",
        "agent_id": agent_id,
        "timestamp": _now_iso(),
        "processed": True,
    }


@router.post("/agents/report-metrics/{agent_id}")
async def report_metrics(
    agent_id: str,
    _: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    requests_counter.inc()
    return {
        "status": "reported",
        "agent_id": agent_id,
        "timestamp": _now_iso(),
        "processed": True,
    }
