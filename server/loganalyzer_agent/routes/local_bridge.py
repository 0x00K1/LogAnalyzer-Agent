"""Local-agent (hybrid bridge) endpoints: /local-agent/plugin/*, /local-agent/jobs/*."""

from __future__ import annotations

import secrets
from typing import Any, Dict, Optional

from fastapi import APIRouter, Header, Request, Response

from ..bridge import (
    LOCAL_PLUGIN_ID,
    BRIDGE_ACCESS_TOKEN_TTL_SECONDS,
    _bridge_identity_from_token,
    _build_plugin_artifact_bytes,
    _build_plugin_manifest,
    _plugin_file_for_platform,
    _post_desktop_connection_event,
    _resolve_connection_endpoint,
)
from .. import bridge as _bridge_module
from ..config import AGENT_ID, AGENT_VERSION, ENDPOINT_URL
from .. import state as _state
from ..state import requests_counter
from ..tasks import (
    _dispatch_user_alert_if_needed,
    _record_task_state,
    _result_summary_from_local_payload,
)
from ..utils import (
    _canonical_user_id,
    _coerce_int,
    _coerce_string,
    _expires_in,
    _extract_bearer_token,
    _is_valid_http_url,
    _now_iso,
    _sanitize_arch,
    _sanitize_os,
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
    values = _normalize_string_list(value, max_items=32)
    return [cap for cap in values if len(cap) <= 64]


def _identity_has_capability(identity: Dict[str, Any], capability: str) -> bool:
    raw = identity.get("capabilities")
    if isinstance(raw, list):
        return capability in raw
    return False


@router.get("/local-agent/plugin/manifest")
async def local_agent_plugin_manifest(
    request: Request,
    os_name: str = "windows",
    arch: str = "amd64",
    plugin_id: str = LOCAL_PLUGIN_ID,
) -> Dict[str, Any]:
    requests_counter.inc()
    base_url = str(request.base_url).rstrip("/")
    manifest = _build_plugin_manifest(
        os_name=os_name,
        arch=arch,
        plugin_id=plugin_id,
        base_url=base_url,
    )
    return {
        "status": "ok",
        "plugin": manifest,
        "required": True,
        "agent_id": AGENT_ID,
        "communication_mode": "hybrid",
        "timestamp": _now_iso(),
    }


@router.get("/local-agent/plugin/artifact")
async def local_agent_plugin_artifact(
    plugin_id: str = LOCAL_PLUGIN_ID,
    os_name: str = "windows",
    arch: str = "amd64",
    version: str = AGENT_VERSION,
) -> Response:
    requests_counter.inc()
    normalized_os = _sanitize_os(os_name)
    normalized_arch = _sanitize_arch(arch)
    artifact = _build_plugin_artifact_bytes(
        plugin_id=plugin_id,
        os_name=normalized_os,
        arch=normalized_arch,
        version=version,
    )
    plugin_file = _plugin_file_for_platform(normalized_os, normalized_arch)
    headers = {"Content-Disposition": f'attachment; filename="{plugin_file}"'}
    return Response(
        content=artifact, media_type="application/octet-stream", headers=headers
    )


@router.post("/local-agent/register")
async def local_agent_register(
    payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    requests_counter.inc()
    payload = payload or {}
    raw_user_id = payload.get("user_id")
    user_id = _canonical_user_id(raw_user_id)
    session_token = _coerce_string(payload.get("bridge_session_token", ""), "")
    bridge_endpoint = _resolve_connection_endpoint(payload.get("bridge_endpoint"))

    if not _bridge_module.LOCAL_AGENT_ENABLED:
        return {
            "status": "rejected",
            "message": "Local agent mode is disabled",
            "timestamp": _now_iso(),
        }
    if raw_user_id is None or not str(raw_user_id).strip() or not session_token:
        return {
            "status": "error",
            "message": "user_id and bridge_session_token are required",
            "timestamp": _now_iso(),
        }
    if not _is_valid_http_url(bridge_endpoint):
        return {
            "status": "error",
            "message": "bridge_endpoint must be a valid http or https URL",
            "timestamp": _now_iso(),
        }

    try:
        capabilities = _sanitize_capabilities(payload.get("capabilities", []))
    except ValueError:
        return {
            "status": "error",
            "message": "capabilities must be a list or comma-separated string",
            "timestamp": _now_iso(),
        }
    try:
        payload_allowed_roots = _normalize_string_list(
            payload.get("allowed_roots", []),
            max_items=64,
        )
    except ValueError:
        return {
            "status": "error",
            "message": "allowed_roots must be a list or comma-separated string",
            "timestamp": _now_iso(),
        }

    from ..utils import _utc_epoch
    async with _state._connection_lock:
        session = _state.bridge_sessions.get(session_token)
        recovered_session = False
        session_allowed_roots = []
        session_capabilities = []

        if session and session.get("user_id") != user_id:
            return {
                "status": "rejected",
                "message": "Bridge session does not match user",
                "timestamp": _now_iso(),
            }

        if session and int(session.get("expires_at", 0)) < _utc_epoch():
            _state.bridge_sessions.pop(session_token, None)
            session = None

        if session:
            session_allowed_roots = session.get("allowed_roots", [])
            if not isinstance(session_allowed_roots, list):
                session_allowed_roots = []
            session_capabilities = session.get("capabilities", [])
        else:
            conn_state = _state.user_connections.get(user_id, {})
            local_bridge_state = (
                conn_state.get("local_bridge", {})
                if isinstance(conn_state.get("local_bridge"), dict)
                else {}
            )
            configured_bridge_endpoint = _resolve_connection_endpoint(
                local_bridge_state.get("endpoint")
            )
            if (
                conn_state.get("status") != "connected"
                or conn_state.get("execution_mode") != "local_preferred"
                or not _is_valid_http_url(configured_bridge_endpoint)
                or configured_bridge_endpoint != bridge_endpoint
            ):
                return {
                    "status": "rejected",
                    "message": "Invalid bridge session token",
                    "timestamp": _now_iso(),
                }

            conn_registration_config = (
                conn_state.get("registration_config", {})
                if isinstance(conn_state.get("registration_config"), dict)
                else {}
            )
            session_allowed_roots = conn_registration_config.get("local_allowed_roots", [])
            if not isinstance(session_allowed_roots, list):
                session_allowed_roots = []
            session_capabilities = local_bridge_state.get("capabilities", [])
            recovered_session = True

        effective_allowed_roots = (
            payload_allowed_roots if payload_allowed_roots else session_allowed_roots
        )

        if isinstance(session_capabilities, list) and session_capabilities:
            capabilities = [cap for cap in capabilities if cap in session_capabilities]

        access_token = f"brg-{secrets.token_urlsafe(32)}"
        _state.bridge_access_tokens[access_token] = {
            "user_id": user_id,
            "endpoint": bridge_endpoint,
            "expires_at": _expires_in(BRIDGE_ACCESS_TOKEN_TTL_SECONDS),
            "capabilities": capabilities,
            "bridge_version": _coerce_string(payload.get("bridge_version", ""), ""),
            "os": _sanitize_os(payload.get("os")),
            "arch": _sanitize_arch(payload.get("arch")),
            "allowed_roots": effective_allowed_roots,
        }

        conn_state = _state.user_connections.get(user_id, {})
        conn_state["local_bridge"] = {
            "healthy": True,
            "endpoint": bridge_endpoint,
            "bridge_version": _coerce_string(payload.get("bridge_version", ""), ""),
            "os": _sanitize_os(payload.get("os")),
            "arch": _sanitize_arch(payload.get("arch")),
            "capabilities": capabilities,
            "allowed_roots": effective_allowed_roots,
            "last_seen": _now_iso(),
        }
        conn_state["last_activity"] = _now_iso()
        _state.user_connections[user_id] = conn_state

    desktop_endpoint = _state.user_connections.get(user_id, {}).get("user_endpoint")
    if desktop_endpoint:
        await _post_desktop_connection_event(
            desktop_endpoint,
            {
                "agent_id": AGENT_ID,
                "status": "plugin_ready",
                "message": "Local plugin is ready",
                "timestamp": _now_iso(),
                "local_bridge": {
                    "endpoint": bridge_endpoint,
                    "healthy": True,
                    "version": _state.bridge_access_tokens[access_token].get(
                        "bridge_version"
                    ),
                },
                "plugin": {
                    "id": LOCAL_PLUGIN_ID,
                    "version": AGENT_VERSION,
                    "state": "ready",
                    "progress": 100,
                },
            },
        )

    return {
        "status": "registered",
        "message": (
            "Local bridge registered (recovered active desktop session)"
            if recovered_session
            else "Local bridge registered"
        ),
        "user_id": user_id,
        "bridge_access_token": access_token,
        "expires_at": _state.bridge_access_tokens[access_token]["expires_at"],
        "recovered_session": recovered_session,
        "timestamp": _now_iso(),
    }


@router.post("/local-agent/jobs/next")
async def local_agent_jobs_next(
    payload: Optional[Dict[str, Any]] = None,
    authorization: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    requests_counter.inc()
    payload = payload or {}
    bridge_id_raw = payload.get("bridge_id")
    bridge_id = _coerce_string(bridge_id_raw, "")
    if bridge_id_raw is not None and not bridge_id:
        return {
            "status": "rejected",
            "message": "bridge_id must be a non-empty string",
            "timestamp": _now_iso(),
        }

    token = _extract_bearer_token(authorization)
    identity = _bridge_identity_from_token(token)
    if not identity:
        return {
            "status": "rejected",
            "message": "Invalid or expired bridge token",
            "timestamp": _now_iso(),
        }
    if not _identity_has_capability(identity, "job_execution"):
        return {
            "status": "rejected",
            "message": "Bridge token does not allow job execution",
            "timestamp": _now_iso(),
        }

    if token and bridge_id:
        token_state = _state.bridge_access_tokens.get(token)
        if isinstance(token_state, dict):
            token_state["bridge_id"] = bridge_id
            token_state["last_seen"] = _now_iso()
            _state.bridge_access_tokens[token] = token_state

    user_id = str(identity.get("user_id", ""))
    async with _state._local_job_lock:
        for task_id, job in _state.local_bridge_jobs.items():
            if job.get("user_id") != user_id:
                continue
            if job.get("status") != "queued":
                continue
            job["status"] = "running"
            job["assigned_at"] = _now_iso()
            _state.local_bridge_jobs[task_id] = job
            async with _state._task_lock:
                _record_task_state(
                    task_id,
                    {
                        "status": "processing",
                        "progress": 10,
                        "bridge_state": "running",
                        "updated_at": _now_iso(),
                        "execution_path": "local_bridge",
                    },
                )
            return {
                "status": "job",
                "job": job,
                "timestamp": _now_iso(),
            }

    return {"status": "no_job", "timestamp": _now_iso()}


@router.post("/local-agent/jobs/{job_id}/heartbeat")
async def local_agent_jobs_heartbeat(
    job_id: str,
    payload: Optional[Dict[str, Any]] = None,
    authorization: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    requests_counter.inc()
    token = _extract_bearer_token(authorization)
    identity = _bridge_identity_from_token(token)
    if not identity:
        return {
            "status": "rejected",
            "message": "Invalid bridge token",
            "timestamp": _now_iso(),
        }
    if not _identity_has_capability(identity, "job_execution"):
        return {
            "status": "rejected",
            "message": "Bridge token does not allow job execution",
            "timestamp": _now_iso(),
        }

    payload = payload or {}
    progress = _coerce_int(payload.get("progress"))
    log_message = _coerce_string(payload.get("message", ""), "")

    async with _state._local_job_lock:
        job = _state.local_bridge_jobs.get(job_id)
        if not job:
            return {
                "status": "not_found",
                "message": "Job not found",
                "timestamp": _now_iso(),
            }
        if job.get("user_id") != identity.get("user_id"):
            return {
                "status": "rejected",
                "message": "Job does not belong to bridge user",
                "timestamp": _now_iso(),
            }
        job["last_heartbeat"] = _now_iso()
        _state.local_bridge_jobs[job_id] = job

    if progress is not None:
        clamped_progress = max(0, min(99, progress))
        update: dict = {"progress": clamped_progress, "updated_at": _now_iso()}
        if log_message:
            update["message"] = log_message
        async with _state._task_lock:
            _record_task_state(job_id, update)

    return {"status": "ok", "job_id": job_id, "timestamp": _now_iso()}


@router.post("/local-agent/jobs/{job_id}/result")
async def local_agent_jobs_result(
    job_id: str,
    payload: Optional[Dict[str, Any]] = None,
    authorization: Optional[str] = Header(default=None),
) -> Dict[str, Any]:
    requests_counter.inc()
    payload = payload or {}
    token = _extract_bearer_token(authorization)
    identity = _bridge_identity_from_token(token)
    if not identity:
        return {
            "status": "rejected",
            "message": "Invalid bridge token",
            "timestamp": _now_iso(),
        }
    if not _identity_has_capability(identity, "job_execution"):
        return {
            "status": "rejected",
            "message": "Bridge token does not allow job execution",
            "timestamp": _now_iso(),
        }

    async with _state._local_job_lock:
        job = _state.local_bridge_jobs.get(job_id)
        if not job:
            return {
                "status": "not_found",
                "message": "Job not found",
                "timestamp": _now_iso(),
            }
        if job.get("user_id") != identity.get("user_id"):
            return {
                "status": "rejected",
                "message": "Job does not belong to bridge user",
                "timestamp": _now_iso(),
            }

    raw_result = (
        payload.get("result") if isinstance(payload.get("result"), dict) else {}
    )
    status_value = _coerce_string(
        payload.get("status", "completed"), "completed"
    ).lower()
    bridge_state = "running"
    if status_value in {"completed", "success"}:
        result = _result_summary_from_local_payload(
            task_id=job_id,
            operation=str(job.get("operation", "")),
            payload=raw_result,
        )
        alert_dispatch = await _dispatch_user_alert_if_needed(
            user_id=str(job.get("user_id", "")),
            task_id=job_id,
            operation=str(job.get("operation", "")),
            result=result,
        )
        _state.task_metrics["successful_tasks"] += 1
        final_status = "completed"
    else:
        result = None
        alert_dispatch = {
            "evaluated": False,
            "delivery_attempted": False,
            "reason": "task_failed",
        }
        _state.task_metrics["failed_tasks"] += 1
        final_status = "failed"
        bridge_state = "failed"

    async with _state._task_lock:
        if final_status == "completed":
            _record_task_state(
                job_id,
                {
                    "status": "completed",
                    "progress": 100,
                    "updated_at": _now_iso(),
                    "execution_path": "local_bridge",
                    "bridge_state": "running",
                    "result": result,
                    "alert_dispatch": alert_dispatch,
                },
            )
        else:
            _record_task_state(
                job_id,
                {
                    "status": "failed",
                    "progress": 100,
                    "updated_at": _now_iso(),
                    "execution_path": "local_bridge",
                    "bridge_state": bridge_state,
                    "error": {
                        "code": "LOCAL_JOB_FAILED",
                        "message": _coerce_string(
                            payload.get(
                                "error_message", "Local bridge execution failed"
                            ),
                            "Local bridge execution failed",
                        ),
                    },
                },
            )

    async with _state._local_job_lock:
        _state.local_bridge_jobs.pop(job_id, None)

    return {
        "status": "received",
        "job_id": job_id,
        "task_status": final_status,
        "timestamp": _now_iso(),
    }
