"""LogAnalyzer Local Bridge — application entry point.

This module is intentionally thin: it wires together routes, lifecycle
events, and CORS middleware.  All heavy logic lives in the sub-modules.

Backward-compatibility re-exports
----------------------------------
Tests import symbols directly from this module::

    from loganalyzer_local_bridge import main as bridge_main

Every name that a test accesses at module level is re-exported here so
existing test code continues to work without change.
"""

from __future__ import annotations

import asyncio
import sqlite3
from typing import Any, Dict, Optional

import httpx  # noqa: F401 — tests patch bridge_main.httpx.AsyncClient

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

# ── Sub-module imports — re-exported for test backward-compat ─────────────────
from .config import (  # noqa: F401
    AGENT_ID,
    APP_VERSION,
    BRIDGE_NAME,
    COLLECTION_AUTO_START,
    DB_PATH,
    DEFAULT_ALLOWED_ROOTS,
    DEFAULT_HOST,
    DEFAULT_PORT,
    PLUGIN_ID,
    PLUGIN_ROOT,
    POLL_INTERVAL_SECONDS,
    REMOTE_ENABLED,
)
from .state import (  # noqa: F401
    _alert_groups,
    _alert_lock,
    _rate_limit_window,
    _watchdog_dirty_sources,
    state,
)
from .database import (  # noqa: F401
    _ensure_local_api_token,
    _get_plugin_state,
    _init_db,
    _load_bridge_session,
    _record_alert_history,
    _record_scan_run,
    _save_bridge_session,
    _set_plugin_state,
)
from .security import (  # noqa: F401
    _file_sha256,
    _manifest_signature_valid,
    _require_local_api_token,
)
from .desktop import (  # noqa: F401
    _desktop_user_alive,
    _post_desktop_event,
    _post_desktop_path,
)
from .alerts import (  # noqa: F401
    _dispatch_alert_from_analysis,
    _generate_alert_dedup_key,
    _load_alert_channels,
    _redacted_alert_channels,
    _save_alert_channels,
)
from .plugin import _download_and_install_plugin  # noqa: F401
from .analyzer import _analyze_lines  # noqa: F401
from .utils import (  # noqa: F401
    _canonical_user_id,
    _current_arch,
    _current_os,
    _merge_allowed_roots,
    _now_iso,
)
from .collector import (  # noqa: F401
    _collector_forever,
    _collector_runtime_status,
    _seed_collector_sources,
    _stop_watchdog,
)
from .scheduler import (  # noqa: F401
    _list_schedules,
    _run_schedule_once,
    _schedule_forever,
    _upsert_schedule,
)
from .jobs import _poll_jobs_forever, _process_job  # noqa: F401

# ── FastAPI application ───────────────────────────────────────────────────────
app = FastAPI(title=BRIDGE_NAME, version=APP_VERSION)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Task handles (module-level so lifecycle + tests can access them) ──────────
_poll_task: Optional[asyncio.Task] = None
_collector_task: Optional[asyncio.Task] = None
_schedule_task: Optional[asyncio.Task] = None
_watchdog_observer: Any = None  # written/read by collector helpers via sys.modules

# ─────────────────────────────────────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────────────────────────────────────


@app.get("/health")
async def health() -> Dict[str, Any]:
    plugin_state = _get_plugin_state(PLUGIN_ID)
    channels = _redacted_alert_channels(_load_alert_channels())
    collectors = _collector_runtime_status()
    return {
        "status": "healthy",
        "service": BRIDGE_NAME,
        "version": APP_VERSION,
        "agent_id": AGENT_ID,
        "timestamp": _now_iso(),
        "bridge": {
            "connected": bool(state.get("bridge_access_token")),
            "server_base_url": state.get("server_base_url"),
            "user_id": state.get("user_id"),
            "last_poll_at": state.get("last_poll_at"),
            "allowed_roots": state.get("allowed_roots", []),
            "remote_enabled": state.get("remote_enabled", False),
            "collection_enabled": state.get("collection_enabled", False),
            "last_collection_at": state.get("last_collection_at"),
            "last_schedule_tick_at": state.get("last_schedule_tick_at"),
        },
        "security": {"token_ready": bool(state.get("local_api_token"))},
        "collectors": collectors,
        "alert_channels": channels,
        "plugin": plugin_state,
    }

def _notify_desktop_event_async(payload: Dict[str, Any]) -> None:
    async def _runner() -> None:
        try:
            await _post_desktop_event(payload)
        except Exception:
            pass

    asyncio.create_task(_runner())


@app.post("/connection/request")
async def connection_request(payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    payload = payload or {}
    state["user_id"] = _canonical_user_id(payload.get("user_id"))
    state["user_endpoint"] = str(payload.get("user_endpoint") or "").strip()
    incoming_auth = str(payload.get("auth_key") or "").strip()
    if incoming_auth:
        state["auth_key"] = incoming_auth
    state["allowed_roots"] = _merge_allowed_roots(payload.get("allowed_roots"))
    if COLLECTION_AUTO_START:
        state["collection_enabled"] = True
    _save_bridge_session()

    plugin_state = _get_plugin_state(PLUGIN_ID)
    if plugin_state.get("state") == "installed":
        _notify_desktop_event_async(
            {
                "agent_id": AGENT_ID,
                "status": "plugin_ready",
                "message": "Local plugin already installed",
                "timestamp": _now_iso(),
                "plugin": {
                    "id": PLUGIN_ID,
                    "version": plugin_state.get("version"),
                    "state": "ready",
                    "progress": 100,
                },
                "local_bridge": {
                    "endpoint": state["bridge_endpoint"],
                    "version": APP_VERSION,
                    "healthy": True,
                },
            }
        )
        return {
            "status": "plugin_ready",
            "message": "Plugin already installed",
            "plugin": plugin_state,
            "allowed_roots": state["allowed_roots"],
            "timestamp": _now_iso(),
        }

    _notify_desktop_event_async(
        {
            "agent_id": AGENT_ID,
            "status": "plugin_install_required",
            "message": "Plugin installation required",
            "timestamp": _now_iso(),
            "plugin": {"id": PLUGIN_ID, "version": "", "state": "missing", "progress": 0},
            "local_bridge": {
                "endpoint": state["bridge_endpoint"],
                "version": APP_VERSION,
                "healthy": True,
            },
        }
    )
    return {
        "status": "plugin_install_required",
        "message": "Plugin installation required",
        "plugin": plugin_state,
        "allowed_roots": state["allowed_roots"],
        "timestamp": _now_iso(),
    }


@app.post("/plugins/install")
async def plugins_install(payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    payload = payload or {}
    if not state.get("remote_enabled", False):
        return {
            "status": "error",
            "message": "Remote integration is disabled in local-only mode",
            "timestamp": _now_iso(),
        }
    server_base_url = str(
        payload.get("server_base_url") or state.get("server_base_url") or ""
    ).rstrip("/")
    plugin_id = str(payload.get("plugin_id") or PLUGIN_ID)
    os_name = str(payload.get("os") or _current_os())
    arch = str(payload.get("arch") or _current_arch())

    if not server_base_url:
        return {
            "status": "error",
            "message": "server_base_url is required",
            "timestamp": _now_iso(),
        }

    _notify_desktop_event_async(
        {
            "agent_id": AGENT_ID,
            "status": "plugin_installing",
            "message": "Plugin installation started",
            "timestamp": _now_iso(),
            "plugin": {"id": plugin_id, "state": "installing", "progress": 10},
            "local_bridge": {
                "endpoint": state["bridge_endpoint"],
                "version": APP_VERSION,
                "healthy": True,
            },
        }
    )

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.get(
                f"{server_base_url}/local-agent/plugin/manifest",
                params={"os_name": os_name, "arch": arch, "plugin_id": plugin_id},
            )
            response.raise_for_status()
            body = response.json()

        plugin_manifest = body.get("plugin")
        if not isinstance(plugin_manifest, dict):
            raise RuntimeError("Manifest payload is invalid")
        if not _manifest_signature_valid(plugin_manifest):
            raise RuntimeError("Manifest signature verification failed")

        installed = await _download_and_install_plugin(plugin_manifest)
        _notify_desktop_event_async(
            {
                "agent_id": AGENT_ID,
                "status": "plugin_ready",
                "message": "Plugin installed successfully",
                "timestamp": _now_iso(),
                "plugin": {
                    "id": plugin_id,
                    "version": installed.get("version"),
                    "state": "ready",
                    "progress": 100,
                },
                "local_bridge": {
                    "endpoint": state["bridge_endpoint"],
                    "version": APP_VERSION,
                    "healthy": True,
                },
            }
        )
        return {"status": "installed", "plugin": installed, "timestamp": _now_iso()}
    except Exception as exc:
        _set_plugin_state(
            plugin_id=plugin_id, version="", plugin_state="error", path=None, last_error=str(exc)
        )
        _notify_desktop_event_async(
            {
                "agent_id": AGENT_ID,
                "status": "error",
                "message": f"Plugin installation failed: {exc}",
                "timestamp": _now_iso(),
                "plugin": {
                    "id": plugin_id,
                    "state": "error",
                    "progress": 100,
                    "error_code": "PLUGIN_INSTALL_FAILED",
                },
                "local_bridge": {
                    "endpoint": state["bridge_endpoint"],
                    "version": APP_VERSION,
                    "healthy": True,
                },
            }
        )
        return {"status": "error", "message": str(exc), "timestamp": _now_iso()}


@app.get("/plugins/status/{plugin_id}")
async def plugins_status(plugin_id: str) -> Dict[str, Any]:
    return {"status": "ok", "plugin": _get_plugin_state(plugin_id), "timestamp": _now_iso()}


@app.post("/bridge/session/apply")
async def bridge_session_apply(payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    payload = payload or {}
    server_base_url = str(payload.get("server_base_url") or "").rstrip("/")
    bridge_session_token = str(payload.get("bridge_session_token") or "").strip()
    user_id = _canonical_user_id(payload.get("user_id"))
    state["user_endpoint"] = str(
        payload.get("user_endpoint") or state.get("user_endpoint") or ""
    ).strip()
    incoming_auth = str(payload.get("auth_key") or state.get("auth_key") or "").strip()
    if incoming_auth:
        state["auth_key"] = incoming_auth
    state["allowed_roots"] = _merge_allowed_roots(payload.get("allowed_roots"))
    if COLLECTION_AUTO_START:
        state["collection_enabled"] = True

    if not state.get("remote_enabled", False):
        if not user_id:
            return {
                "status": "error",
                "message": "user_id is required",
                "timestamp": _now_iso(),
            }
        state["user_id"] = user_id
        return {
            "status": "connected",
            "message": "Bridge session applied (local-only mode; remote polling disabled)",
            "mode": "local_only",
            "allowed_roots": state["allowed_roots"],
            "timestamp": _now_iso(),
        }

    if not server_base_url or not bridge_session_token or not user_id:
        return {
            "status": "error",
            "message": "server_base_url, bridge_session_token, and user_id are required",
            "timestamp": _now_iso(),
        }

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
                f"{server_base_url}/local-agent/register",
                json={
                    "user_id": user_id,
                    "bridge_session_token": bridge_session_token,
                    "bridge_endpoint": state["bridge_endpoint"],
                    "bridge_version": APP_VERSION,
                    "capabilities": ["plugin_install", "job_execution", "log_analysis"],
                    "os": _current_os(),
                    "arch": _current_arch(),
                    "allowed_roots": state["allowed_roots"],
                },
            )
            body = response.json()

        if body.get("status") != "registered":
            raise RuntimeError(str(body.get("message") or "Bridge registration failed"))

        state["server_base_url"] = server_base_url
        state["bridge_access_token"] = str(body.get("bridge_access_token") or "")
        state["user_id"] = user_id
        _save_bridge_session()
        return {
            "status": "connected",
            "message": "Bridge session applied",
            "allowed_roots": state["allowed_roots"],
            "timestamp": _now_iso(),
        }
    except Exception as exc:
        return {"status": "error", "message": str(exc), "timestamp": _now_iso()}


@app.post("/search", dependencies=[Depends(_require_local_api_token)])
async def search(payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    from .scheduler import _run_search_request  # noqa: PLC0415

    payload = payload or {}
    allowed_roots = _merge_allowed_roots(payload.get("allowed_roots"))
    try:
        result = _run_search_request(payload, allowed_roots)
    except Exception as exc:
        return {
            "status": "failed",
            "message": str(exc),
            "timestamp": _now_iso(),
        }

    analysis = (
        result.get("analysis", {}) if isinstance(result.get("analysis"), dict) else {}
    )
    await _dispatch_alert_from_analysis(
        analysis,
        {
            "source": result.get("source", "search_targets"),
            "source_type": "ad_hoc_search",
            "pattern": result.get("pattern", ""),
        },
    )
    return result


@app.post("/scans/schedules", dependencies=[Depends(_require_local_api_token)])
async def schedules_create(payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    payload = payload or {}
    query = payload.get("query") if isinstance(payload.get("query"), dict) else {}
    targets = payload.get("targets") if isinstance(payload.get("targets"), list) else []
    if not query.get("pattern"):
        return {"status": "failed", "message": "query.pattern is required", "timestamp": _now_iso()}
    created = _upsert_schedule(
        {
            "schedule_id": payload.get("schedule_id"),
            "name": payload.get("name") or "Pattern Scan",
            "enabled": payload.get("enabled", True),
            "interval_seconds": payload.get("interval_seconds", POLL_INTERVAL_SECONDS),
            "targets": targets,
            "query": query,
            "severity_threshold": payload.get("severity_threshold", ""),
            "max_lines": payload.get("max_lines", 1000),
            "lookback_seconds": payload.get("lookback_seconds", 3600),
        }
    )
    return {"status": "ok", "schedule": created, "timestamp": _now_iso()}


@app.get("/scans/schedules", dependencies=[Depends(_require_local_api_token)])
async def schedules_list() -> Dict[str, Any]:
    schedules = _list_schedules()
    return {"status": "ok", "schedules": schedules, "total": len(schedules), "timestamp": _now_iso()}


@app.delete("/scans/schedules/{schedule_id}", dependencies=[Depends(_require_local_api_token)])
async def schedules_delete(schedule_id: str) -> Dict[str, Any]:
    from .database import _db_path  # noqa: PLC0415

    with sqlite3.connect(_db_path()) as conn:
        conn.execute("DELETE FROM scan_schedules WHERE schedule_id = ?", (schedule_id,))
        conn.commit()
    return {"status": "deleted", "schedule_id": schedule_id, "timestamp": _now_iso()}


@app.post(
    "/scans/schedules/{schedule_id}/run",
    dependencies=[Depends(_require_local_api_token)],
)
async def schedules_run(schedule_id: str) -> Dict[str, Any]:
    schedules = {item["schedule_id"]: item for item in _list_schedules()}
    schedule = schedules.get(schedule_id)
    if not schedule:
        return {"status": "failed", "message": "Schedule not found", "timestamp": _now_iso()}
    try:
        result = await _run_schedule_once(schedule)
    except Exception as exc:
        return {"status": "failed", "message": str(exc), "timestamp": _now_iso()}
    return {"status": "ok", "result": result, "timestamp": _now_iso()}


@app.post("/alerts/test", dependencies=[Depends(_require_local_api_token)])
async def alerts_test(payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    payload = payload or {}
    lines = [
        f"{_now_iso()} ERROR failed password for invalid user admin from 10.0.0.1",
        f"{_now_iso()} WARNING permission denied for /etc/shadow",
    ]
    analysis = _analyze_lines(lines, severity_threshold="warning")
    if "risk_score" in payload:
        try:
            analysis["risk_score"] = float(payload.get("risk_score"))
            analysis["risk_level"] = "high" if analysis["risk_score"] >= 70 else "medium"
        except Exception:
            pass
    alert_id = await _dispatch_alert_from_analysis(
        analysis,
        {
            "source": str(payload.get("source") or "test_alert"),
            "source_type": "test",
            "subject": str(payload.get("subject") or "test_alert"),
        },
    )
    return {
        "status": "ok",
        "alert_id": alert_id,
        "triggered": bool(alert_id),
        "analysis": analysis,
        "timestamp": _now_iso(),
    }


@app.get("/alerts/channels", dependencies=[Depends(_require_local_api_token)])
async def alerts_channels_get() -> Dict[str, Any]:
    channels = _load_alert_channels()
    return {
        "status": "ok",
        "channels": _redacted_alert_channels(channels),
        "timestamp": _now_iso(),
    }


@app.put("/alerts/channels", dependencies=[Depends(_require_local_api_token)])
async def alerts_channels_put(payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    payload = payload or {}
    updated = _save_alert_channels(payload if isinstance(payload, dict) else {})
    return {
        "status": "ok",
        "channels": _redacted_alert_channels(updated),
        "timestamp": _now_iso(),
    }


@app.post("/connection/disconnect")
async def connection_disconnect(payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    _ = payload or {}
    state["bridge_access_token"] = ""
    state["server_base_url"] = ""
    state["user_id"] = ""
    state["user_endpoint"] = ""
    state["auth_key"] = ""
    state["allowed_roots"] = list(DEFAULT_ALLOWED_ROOTS)
    state["collection_enabled"] = False
    _stop_watchdog()

    from .database import _db_path  # noqa: PLC0415

    with sqlite3.connect(_db_path()) as conn:
        conn.execute("DELETE FROM bridge_session")
        conn.commit()

    return {"status": "disconnected", "timestamp": _now_iso()}


# ─────────────────────────────────────────────────────────────────────────────
# Lifecycle
# ─────────────────────────────────────────────────────────────────────────────


@app.on_event("startup")
async def on_startup() -> None:
    global _collector_task, _poll_task, _schedule_task

    _init_db()
    _ensure_local_api_token()
    _save_alert_channels(_load_alert_channels())
    _seed_collector_sources()
    _load_bridge_session()
    state["remote_enabled"] = REMOTE_ENABLED

    if (
        state.get("remote_enabled")
        and state["server_base_url"]
        and state["bridge_access_token"]
    ):
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                response = await client.post(
                    f"{state['server_base_url']}/local-agent/jobs/next",
                    headers={"Authorization": f"Bearer {state['bridge_access_token']}"},
                    json={"bridge_id": "loganalyzer-local-bridge"},
                )
                body = response.json()
            if body.get("status") == "rejected":
                state["server_base_url"] = ""
                state["bridge_access_token"] = ""
                state["user_id"] = ""
                state["allowed_roots"] = list(DEFAULT_ALLOWED_ROOTS)
                from .database import _db_path  # noqa: PLC0415

                with sqlite3.connect(_db_path()) as conn:
                    conn.execute("DELETE FROM bridge_session")
                    conn.commit()
        except Exception:
            pass
    else:
        state["server_base_url"] = ""
        state["bridge_access_token"] = ""

    if state.get("remote_enabled") and (_poll_task is None or _poll_task.done()):
        _poll_task = asyncio.create_task(_poll_jobs_forever())
    if _collector_task is None or _collector_task.done():
        state["collection_enabled"] = bool(
            COLLECTION_AUTO_START and str(state.get("user_endpoint") or "").strip()
        )
        _collector_task = asyncio.create_task(_collector_forever())
    if _schedule_task is None or _schedule_task.done():
        _schedule_task = asyncio.create_task(_schedule_forever())


@app.on_event("shutdown")
async def on_shutdown() -> None:
    global _collector_task, _poll_task, _schedule_task

    if _poll_task is not None:
        _poll_task.cancel()
    if _collector_task is not None:
        _collector_task.cancel()
    if _schedule_task is not None:
        _schedule_task.cancel()
    _stop_watchdog()
