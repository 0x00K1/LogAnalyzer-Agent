"""Task endpoints: /task, /task/status/{task_id}, /task/cancel, /tasks/info."""

from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, Optional

from fastapi import APIRouter, Header
from fastapi.responses import JSONResponse

from ..bridge import (
    _resolve_bridge_state,
)
from .. import bridge as _bridge_module
from ..catalog import (
    InvalidTaskParameterError,
    RECOMMENDED_TASK_TEMPLATES,
    SUPPORTED_EXECUTION_MODES,
    SUPPORTED_TASK_OPERATIONS,
    TASK_CATALOG,
    VALID_TASK_PRIORITIES,
)
from ..config import AGENT_ID
from .. import state as _state
from .. import tasks as _tasks_module
from ..state import requests_counter
from ..utils import _canonical_user_id, _extract_bearer_token, _now_iso

router = APIRouter()
_TERMINAL_STATUSES = {"completed", "failed", "invalid", "cancelled"}


def _supports_async(operation: str) -> bool:
    for task in TASK_CATALOG:
        if str(task.get("operation", "")).strip() == operation:
            return bool(task.get("supports_async", True))
    return False


def _extract_user_id_from_token(token: str) -> Optional[str]:
    """Extract *user_id* from an agent token of the form ``agt-{user_id}-{timestamp}``.

    Returns ``None`` when the token is absent, malformed, or the extracted
    candidate is empty.
    """
    if not token or not token.startswith("agt-"):
        return None
    # Strip the "agt-" prefix, then remove the trailing integer timestamp.
    stripped = token[4:]
    parts = stripped.rsplit("-", 1)
    if len(parts) == 2 and parts[1].isdigit():
        candidate = parts[0].strip()
        return candidate if candidate else None
    return stripped.strip() or None


def _resolve_user_id(authorization: Optional[str]) -> str:
    """Determine the acting user from the *Authorization* header.

    Resolution order:
    1. Parse the ``agt-{user_id}-{ts}`` bearer token if present.
    2. If no valid token, use the sole connected user (when exactly one exists).
    3. Fall back to the canonical default (``desktop_user``).
    """
    token = _extract_bearer_token(authorization)
    user_id = _extract_user_id_from_token(token)
    if user_id:
        return user_id
    # Single-user fallback: useful in the common single-desktop deployment.
    connected = [
        uid
        for uid, conn in _state.user_connections.items()
        if conn.get("status") == "connected"
    ]
    if len(connected) == 1:
        return connected[0]
    return _canonical_user_id(None)  # → "desktop_user"


@router.get("/tasks/info")
async def tasks_info() -> Dict[str, Any]:
    requests_counter.inc()
    return {
        "agent_id": AGENT_ID,
        "available_tasks": TASK_CATALOG,
        "total_tasks": len(TASK_CATALOG),
        "recommended_task_templates": RECOMMENDED_TASK_TEMPLATES,
    }


@router.post("/task/cancel")
async def cancel_task(payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    requests_counter.inc()
    payload = payload or {}
    task_id = str(payload.get("task_id", "")).strip()
    if not task_id:
        return {
            "status": "invalid",
            "task_id": "",
            "cancelled": False,
            "message": "task_id is required",
            "updated_at": _now_iso(),
        }

    async with _state._task_lock:
        task_state = _state.task_store.get(task_id)
        if not task_state:
            return {
                "status": "not_found",
                "task_id": task_id,
                "cancelled": False,
                "message": "Task not found",
                "updated_at": _now_iso(),
            }

        operation = task_state.get("operation", "unknown")
        current_status = str(task_state.get("status", "failed")).lower()
        if current_status in _TERMINAL_STATUSES:
            return {
                "status": "already_terminal",
                "task_id": task_id,
                "operation": operation,
                "cancelled": False,
                "message": f"Task is already {current_status}",
                "updated_at": task_state.get("updated_at", _now_iso()),
            }

        task_state["status"] = "cancelled"
        task_state["progress"] = 100
        task_state["updated_at"] = _now_iso()
        task_state.pop("result", None)
        task_state["error"] = {
            "code": "TASK_CANCELLED",
            "message": "Task was cancelled by request",
        }

    async with _state._local_job_lock:
        _state.local_bridge_jobs.pop(task_id, None)

    handle = _state.async_task_handles.pop(task_id, None)
    if handle is not None and not handle.done():
        handle.cancel()

    return {
        "status": "cancelled",
        "task_id": task_id,
        "operation": operation,
        "cancelled": True,
        "message": "Task cancelled successfully",
        "updated_at": _now_iso(),
    }


@router.post("/task")
async def run_task(
    payload: Optional[Dict[str, Any]] = None,
    authorization: Optional[str] = Header(default=None),
) -> Any:
    requests_counter.inc()
    payload = payload or {}
    # The agent resolves who the acting user is — the client must not dictate it.
    resolved_user_id = _resolve_user_id(authorization)
    req = _tasks_module._normalize_task_request(payload)
    req["user_id"] = resolved_user_id  # override any value the payload may carry

    # Inherit execution_mode from the user's connection state when the caller did
    # not explicitly send the field (desktop tasks never do).
    if not payload.get("execution_mode") and not payload.get("mode"):
        conn_mode = (
            _state.user_connections.get(resolved_user_id, {})
            .get("execution_mode", "")
        )
        if conn_mode in SUPPORTED_EXECUTION_MODES:
            req["execution_mode"] = conn_mode

    # Strip any client-supplied allowed_roots and re-inject from connection state
    # so the caller cannot bypass path restrictions set at connection-configure time.
    req_params = dict(req["parameters"])
    req_params.pop("allowed_roots", None)
    conn_allowed_roots = (
        _state.user_connections
        .get(resolved_user_id, {})
        .get("local_bridge", {})
        .get("allowed_roots", [])
    )
    if isinstance(conn_allowed_roots, list) and conn_allowed_roots:
        req_params["allowed_roots"] = conn_allowed_roots
    req["parameters"] = req_params

    _state.task_metrics["total_tasks"] += 1

    if req["priority"] not in VALID_TASK_PRIORITIES:
        _state.task_metrics["failed_tasks"] += 1
        return {
            "status": "invalid",
            "task_id": req["task_id"],
            "operation": req["operation"],
            "error": {
                "code": "INVALID_PRIORITY",
                "message": f"priority must be one of {sorted(VALID_TASK_PRIORITIES)}",
            },
            "message": "Task request rejected",
        }

    if req["operation"] not in SUPPORTED_TASK_OPERATIONS:
        _state.task_metrics["failed_tasks"] += 1
        return {
            "status": "invalid",
            "task_id": req["task_id"],
            "operation": req["operation"],
            "error": {
                "code": "UNSUPPORTED_OPERATION",
                "message": f"Unsupported operation: {req['operation']}",
            },
            "message": "Task operation is not supported",
        }

    async with _state._task_lock:
        existing = _state.task_store.get(req["task_id"])
    if existing and existing.get("status") not in {"completed", "failed", "invalid"}:
        _state.task_metrics["failed_tasks"] += 1
        return {
            "status": "invalid",
            "task_id": req["task_id"],
            "operation": req["operation"],
            "error": {
                "code": "TASK_ID_CONFLICT",
                "message": f"Task {req['task_id']!r} is already active; use a unique task_id",
            },
            "message": "Task request rejected",
        }

    started_at = _now_iso()
    bridge_state = _resolve_bridge_state(req["user_id"])
    use_local_bridge = (
        _bridge_module.LOCAL_AGENT_ENABLED
        and req["execution_mode"] == "local_preferred"
        and bridge_state == "ready"
    )

    if req["execution_mode"] == "local_preferred" and not use_local_bridge:
        if req["bridge_required"]:
            _state.task_metrics["failed_tasks"] += 1
            return {
                "status": "failed",
                "task_id": req["task_id"],
                "operation": req["operation"],
                "error": {
                    "code": "BRIDGE_UNAVAILABLE",
                    "message": "Local bridge is unavailable for local_preferred execution",
                },
                "message": "Task execution failed",
                "execution_path": "remote",
                "bridge_state": "unavailable",
                "started_at": started_at,
                "completed_at": _now_iso(),
            }
        bridge_state = "unavailable"

    if use_local_bridge:
        queued = await _tasks_module._queue_local_bridge_task(req, started_at)
        if queued.get("returned"):
            return queued["response"]

    if req["async_mode"]:
        if not _supports_async(req["operation"]):
            _state.task_metrics["failed_tasks"] += 1
            return {
                "status": "invalid",
                "task_id": req["task_id"],
                "operation": req["operation"],
                "error": {
                    "code": "ASYNC_NOT_SUPPORTED",
                    "message": f"Operation '{req['operation']}' does not support asynchronous execution",
                },
                "message": "Task request rejected",
            }

        async with _state._task_lock:
            _state.task_store[req["task_id"]] = {
                "task_id": req["task_id"],
                "operation": req["operation"],
                "status": "queued",
                "progress": 0,
                "started_at": started_at,
                "updated_at": started_at,
                "execution_path": "remote",
                "bridge_state": bridge_state,
            }
        async_handle = asyncio.create_task(
            _tasks_module._run_async_task(
                req["user_id"],
                req["task_id"],
                req["operation"],
                req["parameters"],
                req["timeout"],
            )
        )
        _state.async_task_handles[req["task_id"]] = async_handle
        return JSONResponse(
            content={
                "status": "queued",
                "task_id": req["task_id"],
                "operation": req["operation"],
                "message": "Task queued for execution",
                "progress": 0,
                "execution_path": "remote",
                "bridge_state": bridge_state,
                "status_url": f"/task/status/{req['task_id']}",
                "started_at": started_at,
            },
            status_code=202,
        )

    task_started = time.perf_counter()
    timeout_secs = float(req["timeout"]) if req["timeout"] and req["timeout"] > 0 else None
    try:
        if timeout_secs:
            result = await asyncio.wait_for(
                _tasks_module._execute_operation(
                    req["task_id"], req["operation"], req["parameters"]
                ),
                timeout=timeout_secs,
            )
        else:
            result = await _tasks_module._execute_operation(
                req["task_id"], req["operation"], req["parameters"]
            )
        alert_dispatch = await _tasks_module._dispatch_user_alert_if_needed(
            user_id=req["user_id"],
            task_id=req["task_id"],
            operation=req["operation"],
            result=result,
        )
        elapsed = max(0.0, time.perf_counter() - task_started)
        _state.task_metrics["total_exec_time_seconds"] += elapsed
        _state.task_metrics["successful_tasks"] += 1

        response: Dict[str, Any] = {
            "status": "success",
            "task_id": req["task_id"],
            "operation": req["operation"],
            "result": result,
            "execution_time": round(elapsed * 1000, 3),
            "started_at": started_at,
            "completed_at": _now_iso(),
            "execution_path": "remote",
            "bridge_state": bridge_state,
            "alert_dispatch": alert_dispatch,
        }

        # Legacy compatibility for old payload shape {data: {...}}.
        if req["legacy_mode"] and isinstance(result, dict):
            response["processed_items"] = int(result.get("analyzed_lines", 0))
            response["legacy_status"] = "completed"

        return response
    except asyncio.TimeoutError:
        elapsed = max(0.0, time.perf_counter() - task_started)
        _state.task_metrics["total_exec_time_seconds"] += elapsed
        _state.task_metrics["failed_tasks"] += 1
        timeout_response: Dict[str, Any] = {
            "status": "failed",
            "task_id": req["task_id"],
            "operation": req["operation"],
            "error": {
                "code": "TASK_TIMEOUT",
                "message": f"Task timed out after {timeout_secs:.0f}s",
            },
            "message": "Task execution timed out",
            "execution_time": round(elapsed * 1000, 3),
            "started_at": started_at,
            "completed_at": _now_iso(),
            "execution_path": "remote",
            "bridge_state": bridge_state,
        }
        if req["legacy_mode"]:
            timeout_response["legacy_status"] = "failed"
        return timeout_response
    except InvalidTaskParameterError as exc:
        # Operation handler reported a fixable input problem. Mapping this to
        # INVALID_PARAMETER (or MISSING_REQUIRED_PARAMETER) lets the orchestrator
        # route the failure through its retryable fast-path instead of the
        # ambiguous TASK_EXECUTION_ERROR AI-classification tier.
        elapsed = max(0.0, time.perf_counter() - task_started)
        _state.task_metrics["total_exec_time_seconds"] += elapsed
        _state.task_metrics["failed_tasks"] += 1
        param_error: Dict[str, Any] = {
            "code": getattr(exc, "code", "INVALID_PARAMETER"),
            "message": str(exc),
        }
        field_hint = getattr(exc, "field", None)
        if field_hint:
            param_error["field"] = field_hint
        param_response: Dict[str, Any] = {
            "status": "failed",
            "task_id": req["task_id"],
            "operation": req["operation"],
            "error": param_error,
            "message": "Task request rejected due to invalid parameters",
            "execution_time": round(elapsed * 1000, 3),
            "started_at": started_at,
            "completed_at": _now_iso(),
            "execution_path": "remote",
            "bridge_state": bridge_state,
        }
        if req["legacy_mode"]:
            param_response["legacy_status"] = "failed"
        return param_response
    except Exception as exc:
        elapsed = max(0.0, time.perf_counter() - task_started)
        _state.task_metrics["total_exec_time_seconds"] += elapsed
        _state.task_metrics["failed_tasks"] += 1
        error_response: Dict[str, Any] = {
            "status": "failed",
            "task_id": req["task_id"],
            "operation": req["operation"],
            "error": {
                "code": "TASK_EXECUTION_ERROR",
                "message": str(exc),
            },
            "message": "Task execution failed",
            "execution_time": round(elapsed * 1000, 3),
            "started_at": started_at,
            "completed_at": _now_iso(),
            "execution_path": "remote",
            "bridge_state": bridge_state,
        }
        if req["legacy_mode"]:
            error_response["legacy_status"] = "failed"
        return error_response


@router.get("/task/status/{task_id}")
async def task_status(task_id: str) -> Dict[str, Any]:
    requests_counter.inc()
    async with _state._task_lock:
        task_state = _state.task_store.get(task_id)

    if not task_state:
        return {
            "task_id": task_id,
            "status": "failed",
            "operation": "unknown",
            "error": {
                "code": "TASK_NOT_FOUND",
                "message": "Task not found",
            },
            "updated_at": _now_iso(),
        }

    response: Dict[str, Any] = {
        "task_id": task_id,
        "status": task_state.get("status", "failed"),
        "operation": task_state.get("operation", "unknown"),
        "progress": task_state.get("progress"),
        "started_at": task_state.get("started_at"),
        "updated_at": task_state.get("updated_at", _now_iso()),
        "execution_path": task_state.get("execution_path", "remote"),
        "bridge_state": task_state.get("bridge_state", "unavailable"),
    }
    if "result" in task_state:
        response["result"] = task_state["result"]
    if "error" in task_state:
        response["error"] = task_state["error"]
    if "alert_dispatch" in task_state:
        response["alert_dispatch"] = task_state["alert_dispatch"]
    return response
