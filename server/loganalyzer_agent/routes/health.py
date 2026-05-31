"""Health and liveness endpoints: /, /ping, /health, /health/detailed."""

from __future__ import annotations

import time
from typing import Any, Dict

from fastapi import APIRouter

from ..config import AGENT_CAPABILITIES, AGENT_FEATURES, AGENT_ID, AGENT_VERSION
from ..database import _database_is_healthy
from .. import state as _state
from ..registration import (
    _build_recommendations,
    _contract_health_status,
    _current_service_status,
)
from ..state import get_uptime_seconds, requests_counter
from ..utils import _now_iso

router = APIRouter()


@router.get("/")
async def root() -> Dict[str, Any]:
    requests_counter.inc()
    return {
        "service": "LogAnalyzer Agent",
        "version": AGENT_VERSION,
        "status": _current_service_status(),
        "agent_id": AGENT_ID,
        "communication_mode": "hybrid",
        "capabilities": AGENT_CAPABILITIES,
        "features": AGENT_FEATURES,
        "api_docs": "/docs",
        "health": "/health/detailed",
        "metrics": "/metrics",
    }


@router.get("/ping")
async def ping() -> Dict[str, Any]:
    requests_counter.inc()
    started = time.perf_counter()
    return {
        "status": "pong",
        "agent_id": AGENT_ID,
        "timestamp": _now_iso(),
        "response_time": f"{(time.perf_counter() - started) * 1000:.2f}ms",
    }


@router.get("/health")
async def health() -> Dict[str, Any]:
    requests_counter.inc()
    return {
        "status": _contract_health_status(),
        "agent_id": AGENT_ID,
        "timestamp": _now_iso(),
    }


@router.get("/health/detailed")
async def health_detailed() -> Dict[str, Any]:
    requests_counter.inc()
    db_healthy = _database_is_healthy()
    status_value = _contract_health_status()
    return {
        "status": status_value,
        "timestamp": _now_iso(),
        "version": AGENT_VERSION,
        "agent_id": AGENT_ID,
        "components": {
            "database": {"status": "healthy" if db_healthy else "unhealthy"},
            "registration": {
                "status": (
                    "healthy" if _state.registration_state["registered"] else "degraded"
                )
            },
            "analyzer": {"status": "healthy"},
        },
        "performance": {
            "uptime_seconds": get_uptime_seconds(),
            "total_tasks": _state.task_metrics["total_tasks"],
            "successful_tasks": _state.task_metrics["successful_tasks"],
            "failed_tasks": _state.task_metrics["failed_tasks"],
            "total_log_records_processed": _state.task_metrics["log_records_processed"],
        },
        "external_services": {
            "arcp": {
                "status": (
                    "healthy" if _state.registration_state["registered"] else "degraded"
                ),
                "access_token_present": _state.registration_state["access_token_present"],
                "last_registration_at": _state.registration_state["last_registration_at"],
            }
        },
        "recommendations": _build_recommendations(db_healthy),
    }
