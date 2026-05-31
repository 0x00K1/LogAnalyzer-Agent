"""Connection management endpoints: /connection/request|configure|status|disconnect|notify."""

from __future__ import annotations

import secrets
import time
from typing import Any, Dict, Optional

from fastapi import APIRouter, Request

from ..bridge import (
    LOCAL_BRIDGE_DEFAULT_ENDPOINT,
    LOCAL_BRIDGE_MIN_VERSION,
    LOCAL_PLUGIN_ID,
    BRIDGE_SESSION_TTL_SECONDS,
    _build_plugin_requirements,
    _normalize_user_endpoint,
    _post_desktop_connection_event,
    _resolve_connection_endpoint,
)
from .. import bridge as _bridge_module
from ..catalog import SUPPORTED_EXECUTION_MODES
from ..config import AGENT_CAPABILITIES, AGENT_ID, AGENT_VERSION, ENDPOINT_URL
from ..registration import get_agent_requirements
from .. import state as _state
from ..state import requests_counter
from ..utils import (
    _canonical_user_id,
    _coerce_int,
    _coerce_string,
    _expires_in,
    _is_valid_http_url,
    _now_iso,
    _sanitize_arch,
    _sanitize_os,
    _utc_epoch,
)

router = APIRouter()


def _normalize_string_list(value: Any, max_items: int = 64) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = value.split(",")
    elif isinstance(value, list):
        items = value
    else:
        raise ValueError("must be a string or list")

    normalized: list[str] = []
    for item in items:
        cleaned = _coerce_string(item, "")
        if not cleaned:
            continue
        if cleaned not in normalized:
            normalized.append(cleaned)
        if len(normalized) >= max_items:
            break
    return normalized


def _sanitize_capabilities(value: Any) -> list[str]:
    capabilities = _normalize_string_list(value, max_items=32)
    return [cap for cap in capabilities if len(cap) <= 64]


def _merge_registration_defaults(
    existing: Dict[str, Any],
    incoming: Dict[str, Any],
) -> Dict[str, Any]:
    """Fill missing incoming registration fields from an existing connection."""
    merged = dict(existing) if isinstance(existing, dict) else {}
    for key, value in incoming.items():
        if value is None and key in merged:
            continue
        merged[key] = value
    return merged


def _normalize_registration_config(registration: Dict[str, Any]) -> Dict[str, Any]:
    log_directory = _coerce_string(registration.get("log_directory", ""), "")
    if not log_directory:
        raise ValueError("registration.log_directory is required")

    analysis_interval = _coerce_int(registration.get("analysis_interval"))
    if analysis_interval is None or analysis_interval <= 0:
        raise ValueError("registration.analysis_interval must be a positive integer")

    log_patterns = _coerce_string(
        registration.get("log_patterns", ".*\\.log$"), ".*\\.log$"
    )

    raw_alert_threshold = registration.get("alert_threshold")
    alert_threshold = 5
    if raw_alert_threshold is not None:
        parsed_threshold = _coerce_int(raw_alert_threshold)
        if parsed_threshold is None or parsed_threshold < 0:
            raise ValueError("registration.alert_threshold must be a non-negative integer")
        alert_threshold = parsed_threshold

    local_allowed_roots = _normalize_string_list(
        registration.get("local_allowed_roots", []),
        max_items=64,
    )

    return {
        "log_directory": log_directory,
        "analysis_interval": analysis_interval,
        "log_patterns": log_patterns,
        "alert_threshold": alert_threshold,
        "local_allowed_roots": local_allowed_roots,
    }


@router.post("/connection/request")
async def connection_request(
    request: Request,
    payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    requests_counter.inc()
    payload = payload or {}
    raw_user_id = payload.get("user_id")
    user_id = _canonical_user_id(raw_user_id) if raw_user_id else None
    user_endpoint = _normalize_user_endpoint(payload.get("user_endpoint"))
    os_name = _sanitize_os(payload.get("os") or payload.get("platform"))
    arch = _sanitize_arch(payload.get("arch"))
    raw_os = payload.get("os") or payload.get("platform")
    raw_arch = payload.get("arch")
    if not user_id:
        return {
            "status": "rejected",
            "message": "user_id is required",
            "agent_id": AGENT_ID,
        }
    if user_endpoint and not _is_valid_http_url(user_endpoint):
        return {
            "status": "rejected",
            "message": "user_endpoint must be a valid http or https URL",
            "agent_id": AGENT_ID,
        }
    if raw_os is not None and os_name == "unknown":
        return {
            "status": "rejected",
            "message": "os/platform must be one of windows, linux, macos",
            "agent_id": AGENT_ID,
        }
    if raw_arch is not None and arch == "unknown":
        return {
            "status": "rejected",
            "message": "arch must be one of amd64, arm64",
            "agent_id": AGENT_ID,
        }

    async with _state._connection_lock:
        _state.user_connections[user_id] = {
            "status": "pending",
            "user_endpoint": user_endpoint,
            "registered_at": _now_iso(),
            "last_activity": _now_iso(),
            "execution_mode": "remote_only",
            "os": os_name,
            "arch": arch,
            "local_bridge": {
                "healthy": False,
                "endpoint": LOCAL_BRIDGE_DEFAULT_ENDPOINT,
            },
        }

    dynamic_base = str(request.base_url).rstrip("/") if request else ENDPOINT_URL.rstrip("/")
    plugin_requirements = _build_plugin_requirements(
        os_name=os_name,
        arch=arch,
        base_url=dynamic_base,
    )
    return {
        "status": "requirements_needed",
        "message": "Client requirements are provided",
        "agent_id": AGENT_ID,
        "requirements": get_agent_requirements().model_dump(),
        "communication_mode": "hybrid",
        "execution_modes_supported": ["local_preferred", "remote_only"],
        "local_bridge": {
            "required": bool(_bridge_module.LOCAL_AGENT_ENABLED),
            "default_endpoint": LOCAL_BRIDGE_DEFAULT_ENDPOINT,
            "plugin_manifest_url": f"{ENDPOINT_URL}/local-agent/plugin/manifest",
            "min_bridge_version": LOCAL_BRIDGE_MIN_VERSION,
        },
        "plugin_requirements": plugin_requirements,
    }


@router.post("/connection/configure")
async def connection_configure(
    request: Request,
    payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    requests_counter.inc()
    payload = payload or {}
    raw_user_id = payload.get("user_id")
    user_id = _canonical_user_id(raw_user_id) if raw_user_id else None
    registration = payload.get("registration")
    registration_id = f"reg-{int(time.time() * 1000)}"
    execution_mode = _coerce_string(payload.get("execution_mode", ""), "").lower()

    if not user_id or not isinstance(registration, dict):
        return {
            "status": "error",
            "message": "user_id and registration object are required",
            "user_id": user_id or "unknown",
            "registration_id": registration_id,
            "timestamp": _now_iso(),
        }

    async with _state._connection_lock:
        existing_conn_state = dict(_state.user_connections.get(user_id, {}))

    existing_registration = (
        existing_conn_state.get("registration", {})
        if isinstance(existing_conn_state.get("registration"), dict)
        else {}
    )
    if (
        existing_conn_state.get("status") == "connected"
        and isinstance(existing_registration, dict)
        and existing_registration
    ):
        # Desktop restart recovery rebinds the bridge with a minimal registration
        # payload. Reuse the existing validated registration for fields the server
        # already knows so bridge recovery does not fail on required values.
        registration = _merge_registration_defaults(existing_registration, registration)

    try:
        normalized_registration_config = _normalize_registration_config(registration)
    except ValueError as exc:
        return {
            "status": "error",
            "message": str(exc),
            "user_id": user_id,
            "registration_id": registration_id,
            "timestamp": _now_iso(),
        }

    configured_user_endpoint = _normalize_user_endpoint(
        payload.get("user_endpoint") or registration.get("user_endpoint") or ""
    )
    if configured_user_endpoint and not _is_valid_http_url(configured_user_endpoint):
        return {
            "status": "error",
            "message": "user_endpoint must be a valid http or https URL",
            "user_id": user_id,
            "registration_id": registration_id,
            "timestamp": _now_iso(),
        }

    execution_mode_override_warning: Optional[str] = None
    if not execution_mode:
        execution_mode = _coerce_string(
            registration.get("execution_mode", "remote_only"), "remote_only"
        ).lower()
    if execution_mode not in SUPPORTED_EXECUTION_MODES:
        execution_mode_override_warning = (
            f"Unsupported execution_mode '{execution_mode}' was ignored; "
            f"defaulted to 'remote_only'. "
            f"Supported modes: {sorted(SUPPORTED_EXECUTION_MODES)}"
        )
        execution_mode = "remote_only"

    bridge_endpoint = _resolve_connection_endpoint(
        payload.get(
            "local_bridge_endpoint",
            registration.get("local_bridge_endpoint", LOCAL_BRIDGE_DEFAULT_ENDPOINT),
        )
    )
    if not _is_valid_http_url(bridge_endpoint):
        return {
            "status": "error",
            "message": "local_bridge_endpoint must be a valid http or https URL",
            "user_id": user_id,
            "registration_id": registration_id,
            "timestamp": _now_iso(),
        }

    raw_local_bridge_capabilities = registration.get(
        "local_bridge_capabilities", payload.get("local_bridge_capabilities", [])
    )
    try:
        local_bridge_capabilities = _sanitize_capabilities(raw_local_bridge_capabilities)
    except ValueError:
        return {
            "status": "error",
            "message": "local_bridge_capabilities must be a list or comma-separated string",
            "user_id": user_id,
            "registration_id": registration_id,
            "timestamp": _now_iso(),
        }

    os_name = _sanitize_os(registration.get("os", payload.get("os")))
    arch = _sanitize_arch(registration.get("arch", payload.get("arch")))
    raw_os = registration.get("os", payload.get("os"))
    raw_arch = registration.get("arch", payload.get("arch"))
    if raw_os is not None and os_name == "unknown":
        return {
            "status": "error",
            "message": "registration.os must be one of windows, linux, macos",
            "user_id": user_id,
            "registration_id": registration_id,
            "timestamp": _now_iso(),
        }
    if raw_arch is not None and arch == "unknown":
        return {
            "status": "error",
            "message": "registration.arch must be one of amd64, arm64",
            "user_id": user_id,
            "registration_id": registration_id,
            "timestamp": _now_iso(),
        }

    bridge_session_token = ""
    if _bridge_module.LOCAL_AGENT_ENABLED and execution_mode == "local_preferred":
        bridge_session_token = f"brs-{secrets.token_urlsafe(24)}"
        _state.bridge_sessions[bridge_session_token] = {
            "user_id": user_id,
            "issued_at": _utc_epoch(),
            "expires_at": _expires_in(BRIDGE_SESSION_TTL_SECONDS),
            "bridge_endpoint": bridge_endpoint,
            "capabilities": local_bridge_capabilities,
            "allowed_roots": normalized_registration_config["local_allowed_roots"],
        }

    async with _state._connection_lock:
        _state.user_connections[user_id] = {
            "status": "connected",
            "user_endpoint": configured_user_endpoint,
            "registration": registration,
            "registered_at": _now_iso(),
            "last_activity": _now_iso(),
            "registration_id": registration_id,
            "execution_mode": execution_mode,
            "registration_config": normalized_registration_config,
            "local_bridge": {
                "endpoint": bridge_endpoint,
                "healthy": False,
                "capabilities": local_bridge_capabilities,
                "allowed_roots": normalized_registration_config["local_allowed_roots"],
            },
        }

    dynamic_base = str(request.base_url).rstrip("/") if request else ENDPOINT_URL.rstrip("/")
    from ..config import AGENT_AI_CONTEXT
    response: Dict[str, Any] = {
        "status": "connected",
        "message": "Connection configured successfully",
        "user_id": user_id,
        "registration_id": registration_id,
        "agent_token": f"agt-{user_id}-{int(time.time())}",
        "capabilities_enabled": AGENT_CAPABILITIES,
        "ai_context": AGENT_AI_CONTEXT,
        "monitoring_started": True,
        "monitoring_config": {
            "log_directory": normalized_registration_config["log_directory"],
            "analysis_interval_seconds": normalized_registration_config["analysis_interval"],
            "alert_threshold": normalized_registration_config["alert_threshold"],
            "alert_threshold_description": (
                "Alerts fire when risk_score >= alert_threshold. "
                "risk_score is on a 0-100 scale: <35 = low, 35-70 = medium, >=70 = high."
            ),
        },
        "recommended_actions": [
            "Use /task for operations",
            "Use /task/status for async tracking",
        ],
        "communication_mode": "hybrid",
        "execution_mode_active": execution_mode,
        "plugin_requirements": _build_plugin_requirements(
            os_name=os_name,
            arch=arch,
            base_url=dynamic_base,
        ),
        "timestamp": _now_iso(),
    }
    if bridge_session_token:
        response["bridge_session_token"] = bridge_session_token
    else:
        response["execution_mode_active"] = "remote_only"
    if execution_mode_override_warning:
        response["execution_mode_override_warning"] = execution_mode_override_warning

    if execution_mode == "local_preferred":
        await _post_desktop_connection_event(
            _state.user_connections.get(user_id, {}).get("user_endpoint"),
            {
                "agent_id": AGENT_ID,
                "status": "plugin_install_required",
                "message": "Local bridge must apply the bridge session",
                "timestamp": _now_iso(),
                "plugin": {
                    "id": LOCAL_PLUGIN_ID,
                    "version": AGENT_VERSION,
                    "state": "pending",
                    "progress": 0,
                },
                "local_bridge": {
                    "endpoint": bridge_endpoint,
                    "healthy": False,
                    "version": LOCAL_BRIDGE_MIN_VERSION,
                },
            },
        )
    else:
        await _post_desktop_connection_event(
            _state.user_connections.get(user_id, {}).get("user_endpoint"),
            {
                "agent_id": AGENT_ID,
                "status": "connected",
                "message": "Remote-only connection is active",
                "timestamp": _now_iso(),
            },
        )
    return response


@router.get("/connection/status/{user_id}")
async def connection_status(user_id: str) -> Dict[str, Any]:
    requests_counter.inc()
    canonical_user = _canonical_user_id(user_id)
    async with _state._connection_lock:
        conn_state = _state.user_connections.get(canonical_user)

    if not conn_state:
        return {
            "status": "not_connected",
            "user_id": canonical_user,
            "message": "Connection not found",
        }

    return {
        "status": conn_state.get("status", "pending"),
        "user_id": canonical_user,
        "registration_date": conn_state.get("registered_at"),
        "last_activity": conn_state.get("last_activity"),
        "execution_mode": conn_state.get("execution_mode", "remote_only"),
        "local_bridge": conn_state.get("local_bridge"),
        "message": "Connection is active",
    }


@router.post("/connection/disconnect")
async def connection_disconnect(payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    requests_counter.inc()
    payload = payload or {}
    raw_user_id = payload.get("user_id")
    user_id = _canonical_user_id(raw_user_id) if raw_user_id else None
    if not user_id:
        return {
            "status": "error",
            "message": "user_id is required",
            "timestamp": _now_iso(),
        }

    async with _state._connection_lock:
        existed = _state.user_connections.pop(user_id, None)
        for session_token in list(_state.bridge_sessions.keys()):
            if _state.bridge_sessions.get(session_token, {}).get("user_id") == user_id:
                _state.bridge_sessions.pop(session_token, None)
        for access_token in list(_state.bridge_access_tokens.keys()):
            if _state.bridge_access_tokens.get(access_token, {}).get("user_id") == user_id:
                _state.bridge_access_tokens.pop(access_token, None)

    if not existed:
        return {
            "status": "not_found",
            "user_id": user_id,
            "message": "Connection was not found",
            "timestamp": _now_iso(),
        }

    return {
        "status": "disconnected",
        "user_id": user_id,
        "message": "Connection disconnected",
        "timestamp": _now_iso(),
    }


@router.post("/connection/notify")
async def connection_notify(payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    requests_counter.inc()
    payload = payload or {}
    source_agent_id = str(payload.get("agent_id", "")).strip()
    source_agent_endpoint = _normalize_user_endpoint(payload.get("agent_endpoint"))
    source_agent_info = payload.get("agent_info")
    if not source_agent_id:
        return {
            "status": "rejected",
            "message": "agent_id is required",
            "timestamp": _now_iso(),
        }
    if source_agent_endpoint and not _is_valid_http_url(source_agent_endpoint):
        return {
            "status": "rejected",
            "message": "agent_endpoint must be a valid http or https URL",
            "timestamp": _now_iso(),
        }
    if source_agent_info is not None and not isinstance(source_agent_info, dict):
        return {
            "status": "rejected",
            "message": "agent_info must be an object when provided",
            "timestamp": _now_iso(),
        }

    _state.peer_agents[source_agent_id] = {
        "agent_id": source_agent_id,
        "agent_endpoint": source_agent_endpoint,
        "agent_info": source_agent_info if isinstance(source_agent_info, dict) else {},
        "last_notified_at": _now_iso(),
    }

    return {
        "status": "notified",
        "message": "Notification accepted",
        "agent_endpoint": ENDPOINT_URL,
        "peer_agent_endpoint": source_agent_endpoint,
        "timestamp": _now_iso(),
        "next_step": "Use /connection/request to initiate session requirements exchange",
    }
