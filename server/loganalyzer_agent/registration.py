"""ARCP registration flow, attestation, heartbeat, and metrics reporting."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Dict

from arcp.models import (
    AgentRegistration,
    AgentRequirements,
    OptionalConfigField,
    RequiredConfigField,
)

from .arcp_client import ARCPRequestError, LoganalyzerARCPClient, TPRValidationFailed
from .bridge import LOCAL_BRIDGE_DEFAULT_ENDPOINT, LOCAL_BRIDGE_MIN_VERSION, LOCAL_PLUGIN_ID
from .config import (
    AGENT_CAPABILITIES,
    AGENT_ID,
    AGENT_KEY,
    AGENT_NAME,
    AGENT_OWNER,
    AGENT_TYPE,
    AGENT_VERSION,
    CONTAINER_IMAGE_PRIMARY,
    ENDPOINT_URL,
    METRICS_PORT,
    TPR_POLL_INTERVAL_SECONDS,
    TPR_POLL_TIMEOUT_SECONDS,
)
from . import state as _state
from .database import _analyzed_lines_total, _log_count
from .state import get_uptime_seconds
from .utils import _now_iso

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Agent public key (static placeholder for registration)
# ---------------------------------------------------------------------------

AGENT_PUBLIC_KEY_B64 = (
    "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUlJQklqQU5CZ2txaGtpRzl3MEJBUUVGQUFPQ0FRRUF4"
    "cVpEaGZPQmZWUHJOVEY4ZUNuCi9uK1hzSDBNeUYxSlFMRGZxN3Z6aDZNV2U1cGlNb0FoS0lRTGJ6Y2pBVE1K"
    "U0s5emxqWWZsWVFrQVJOTW92CmNNYUFKSnZHcjA3VzBVRDhBWTVUTGhQVGJEYlFjM1lCRXFIVkpHMmZNUTJh"
    "Y0Z6TVpDN2dLS0dsV2hDClExOTZBV1VFdjB1NFArWGNoZS9qSVRHVThqOXQrNlJkVlRLb0VYK1RPMkxNa2RN"
    "bnZPZ0thNGZ0RHJjCm5OdUhGS2pEYjhNR0ZvV0djMjE4UUJ3Y2JDNDFGTU90Z0FBQ0FRRUFCUTE5Ci0tLS0t"
    "RU5EIFBVQkxJQyBLRVktLS0tLQ=="
)

# ---------------------------------------------------------------------------
# Shared ARCP client instance
# ---------------------------------------------------------------------------

arcp_client = LoganalyzerARCPClient()


# ---------------------------------------------------------------------------
# AgentRequirements definition
# ---------------------------------------------------------------------------


def get_agent_requirements() -> AgentRequirements:
    """Define LogAnalyzer requirements for ARCP and desktop clients."""
    return AgentRequirements(
        system_requirements=[
            "Python 3.11+",
            "SQLite database support",
            "File system read access for local logs",
            "Network access for ARCP and agent callbacks",
        ],
        permissions=[
            "Read access to configured log directories",
            "Write access to analysis database",
            "Read access to local bridge plugin directory",
        ],
        dependencies=["sqlite3", "fastapi", "prometheus-client", "arcp-py"],
        minimum_system_version="3.11.0",
        minimum_memory_mb=512,
        minimum_disk_space_mb=1024,
        requires_internet=True,
        network_ports=[str(METRICS_PORT)],
        required_fields=[
            RequiredConfigField(
                name="log_directory",
                label="Log Directory Path",
                type="text",
                description="Directory containing logs to analyze in local mode",
                placeholder="/var/log",
                validation="^/.+",
            ),
            RequiredConfigField(
                name="analysis_interval",
                label="Analysis Interval (minutes)",
                type="number",
                description="How often to run periodic log analysis",
                default_value=15,
                validation="^[1-9][0-9]*$",
            ),
        ],
        optional_fields=[
            OptionalConfigField(
                name="log_patterns",
                label="Log File Patterns",
                type="text",
                description="Glob or regex-like patterns for selecting log files",
                default_value=".*\\.log$",
                category="Filtering",
            ),
            OptionalConfigField(
                name="alert_threshold",
                label="Alert Threshold",
                type="number",
                description="Minimum severity score to trigger alerts",
                default_value=5,
                category="Alerting",
            ),
            OptionalConfigField(
                name="local_allowed_roots",
                label="Allowed Local Roots",
                type="text",
                description="Comma-separated roots permitted for local bridge file reads",
                default_value="",
                category="Security",
            ),
        ],
        schema_version="1.0",
    )


# ---------------------------------------------------------------------------
# Registration payload builder
# ---------------------------------------------------------------------------


def _build_registration_payload() -> Dict[str, Any]:
    from .bridge import LOCAL_AGENT_ENABLED  # avoid circular at module level

    registration = AgentRegistration(
        agent_id=AGENT_ID,
        name=AGENT_NAME,
        agent_type=AGENT_TYPE,
        endpoint=ENDPOINT_URL,
        capabilities=AGENT_CAPABILITIES,
        context_brief=_import_context_brief(),
        ai_context=_import_ai_context(),
        owner=AGENT_OWNER,
        public_key=AGENT_PUBLIC_KEY_B64,
        version=AGENT_VERSION,
        communication_mode="hybrid",
        features=_import_features(),
        requirements=get_agent_requirements(),
        metadata={
            "category": "observability",
            "primary_function": "log_analysis",
            "analysis_types": [
                "pattern_matching",
                "severity_classification",
                "anomaly_detection",
            ],
            "data_sources": ["file_logs", "payload_logs"],
            "features": _import_features(),
            "environment": "containerized",
            "deployment_type": "microservice",
            "communication_mode": "hybrid",
            "local_agent_enabled": LOCAL_AGENT_ENABLED,
            "local_bridge_plugin_id": LOCAL_PLUGIN_ID,
            "local_bridge_default_endpoint": LOCAL_BRIDGE_DEFAULT_ENDPOINT,
            "local_bridge_min_bridge_version": LOCAL_BRIDGE_MIN_VERSION,
        },
    )
    payload = registration.model_dump()
    payload["agent_key"] = AGENT_KEY
    return payload


def _import_context_brief() -> str:
    from .config import AGENT_CONTEXT_BRIEF
    return AGENT_CONTEXT_BRIEF


def _import_ai_context() -> str:
    from .config import AGENT_AI_CONTEXT
    return AGENT_AI_CONTEXT


def _import_features() -> list:
    from .config import AGENT_FEATURES
    return AGENT_FEATURES


# ---------------------------------------------------------------------------
# ARCP registration
# ---------------------------------------------------------------------------


async def _register_with_arcp() -> bool:
    """Attempt full TPR registration with ARCP. Returns True on success."""
    async with _state._registration_lock:
        if _state.registration_state["registered"]:
            return True

        registration_payload = _build_registration_payload()
        validation_payload: Dict[str, Any] = {
            "agent_id": AGENT_ID,
            "agent_type": AGENT_TYPE,
            "endpoint": ENDPOINT_URL,
            "capabilities": AGENT_CAPABILITIES,
            "communication_mode": "hybrid",
            "version": AGENT_VERSION,
        }

        try:
            challenge = await arcp_client.request_attestation_challenge(AGENT_ID)
            challenge_id = str(challenge.get("challenge_id", ""))
            nonce = str(challenge.get("nonce", ""))
            if not challenge_id or not nonce:
                raise ARCPRequestError("Attestation challenge response missing fields")

            validation_payload["sbom"] = arcp_client.build_minimal_cyclonedx_sbom(
                component_name=AGENT_NAME,
                version=AGENT_VERSION,
            )
            validation_payload["container_image"] = CONTAINER_IMAGE_PRIMARY
            validation_payload["is_containerized"] = True
            validation_payload["attestation"] = arcp_client.build_software_attestation(
                challenge_id=challenge_id,
                nonce=nonce,
            )

            response = await arcp_client.register_with_tpr(
                registration_payload=registration_payload,
                validation_payload=validation_payload,
                poll_timeout=float(TPR_POLL_TIMEOUT_SECONDS),
                poll_interval=float(TPR_POLL_INTERVAL_SECONDS),
            )
            _state.registration_state["registered"] = True
            _state.registration_state["last_registration_error"] = None
            _state.registration_state["access_token_present"] = arcp_client.has_access_token
            _state.registration_state["last_registration_at"] = _now_iso()
            logger.info("ARCP registration completed: %s", response.get("status", "ok"))
            return True
        except (ARCPRequestError, TPRValidationFailed) as exc:
            _state.registration_state["registered"] = False
            _state.registration_state["last_registration_error"] = str(exc)
            _state.registration_state["access_token_present"] = arcp_client.has_access_token
            logger.error("ARCP registration failed: %s", exc)
            return False
        except Exception as exc:  # pragma: no cover - defensive guard
            _state.registration_state["registered"] = False
            _state.registration_state["last_registration_error"] = str(exc)
            _state.registration_state["access_token_present"] = arcp_client.has_access_token
            logger.exception("Unexpected ARCP registration failure: %s", exc)
            return False


# ---------------------------------------------------------------------------
# Metrics payload builder
# ---------------------------------------------------------------------------


def _build_metrics_payload() -> Dict[str, Any]:
    total_tasks = max(1, int(_state.task_metrics["total_tasks"]))
    successful = int(_state.task_metrics["successful_tasks"])
    failed = int(_state.task_metrics["failed_tasks"])
    success_rate = successful / total_tasks
    error_rate = failed / total_tasks
    avg_response_seconds = min(
        float(_state.task_metrics["total_exec_time_seconds"]) / total_tasks,
        3600.0,
    )
    reputation = min(
        10.0,
        (success_rate * 8.0)
        + (max(0.0, (1.0 - min(avg_response_seconds, 1.0))) * 2.0),
    )
    return {
        "agent_id": AGENT_ID,
        "total_requests": int(_state.task_metrics["total_tasks"]),
        "requests_processed": successful,
        "success_rate": success_rate,
        "error_rate": error_rate,
        "avg_response_time": avg_response_seconds,
        "average_response_time": avg_response_seconds,
        "reputation_score": reputation,
        "last_active": _now_iso(),
        "uptime": get_uptime_seconds(),
        "total_logs": _log_count(),
        "log_records_processed": _analyzed_lines_total(),
        "agent_status": _current_service_status(),
    }


# ---------------------------------------------------------------------------
# Service status helpers (used by both registration and health routes)
# ---------------------------------------------------------------------------


def _current_service_status() -> str:
    from .database import _database_is_healthy

    if not _state._startup_completed:
        return "starting"
    if not _database_is_healthy():
        return "unhealthy"
    return "healthy" if _state.registration_state["registered"] else "degraded"


def _contract_health_status() -> str:
    from .database import _database_is_healthy

    if not _state._startup_completed:
        return "degraded"
    if not _database_is_healthy():
        return "unhealthy"
    return "healthy" if _state.registration_state["registered"] else "degraded"


def _build_recommendations(db_healthy: bool) -> list[str]:
    recommendations: list[str] = []
    if not db_healthy:
        recommendations.append("Database checks failed. Verify DB_PATH and write access.")
    if not _state.registration_state["registered"]:
        recommendations.append("ARCP registration is degraded. Automatic retries are active.")
    return recommendations


# ---------------------------------------------------------------------------
# Heartbeat task
# ---------------------------------------------------------------------------


async def heartbeat_task() -> None:
    """Send heartbeat and metrics to ARCP; retry registration with backoff on failure."""
    retry_delay = 15.0
    next_retry_at = 0.0

    while True:
        if not _state.registration_state["registered"]:
            now = time.monotonic()
            if now >= next_retry_at:
                success = await _register_with_arcp()
                if success:
                    retry_delay = 15.0
                    next_retry_at = 0.0
                else:
                    next_retry_at = now + retry_delay
                    retry_delay = min(retry_delay * 2.0, 300.0)
            await asyncio.sleep(5)
            continue

        try:
            await arcp_client.update_heartbeat(AGENT_ID)
            await arcp_client.update_metrics(AGENT_ID, _build_metrics_payload())
            _state.registration_state["access_token_present"] = arcp_client.has_access_token
        except ARCPRequestError as exc:
            logger.warning("Heartbeat/metrics update failed: %s", exc)
            _state.registration_state["registered"] = False
            _state.registration_state["last_registration_error"] = str(exc)
        except Exception as exc:  # pragma: no cover - defensive guard
            logger.exception("Unexpected heartbeat failure: %s", exc)
            _state.registration_state["registered"] = False
            _state.registration_state["last_registration_error"] = str(exc)

        await asyncio.sleep(30)
