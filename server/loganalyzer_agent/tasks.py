"""Task normalization, execution, async runner, and local bridge job flow."""

from __future__ import annotations

import asyncio
import codecs
import os
import pathlib
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi.responses import JSONResponse

from .analyzer import (
    _analyze_log_content,
    _normalize_max_lines,
    _read_text_with_limits,
    _search_pattern_content,
)
from .bridge import LOCAL_BRIDGE_SYNC_WAIT_SECONDS
from .catalog import (
    InvalidTaskParameterError,
    SUPPORTED_EXECUTION_MODES,
    VALID_RISK_LEVELS,
    SUPPORTED_TASK_OPERATIONS,
    TASK_ID_PATTERN,
    VALID_CHECK_TYPES,
    VALID_SEVERITY_THRESHOLDS,
    VALID_TASK_PRIORITIES,
    looks_like_instruction_text,
    resolve_windows_event_channel,
)
from .bridge import _post_desktop_connection_event
from .database import _insert_log_entry, _log_count
from . import state as _state
from .utils import _coerce_bool, _coerce_float, _coerce_int, _coerce_string, _now_iso


# ---------------------------------------------------------------------------
# Task state management
# ---------------------------------------------------------------------------


def _record_task_state(task_id: str, updates: Dict[str, Any]) -> None:
    """Merge *updates* into the task store entry for *task_id*."""
    existing = _state.task_store.get(task_id, {})
    merged = dict(existing)
    merged.update(updates)
    _state.task_store[task_id] = merged


def _normalize_alert_threshold(value: Any, default_value: int = 5) -> int:
    threshold = _coerce_int(value)
    if threshold is None or threshold < 0:
        return default_value
    return threshold


def _normalize_alert_risk_score(value: Any) -> Optional[float]:
    score = _coerce_float(value)
    if score is None:
        return None
    return max(0.0, min(100.0, score))


def _normalize_alert_error_rate(value: Any) -> Optional[float]:
    rate = _coerce_float(value)
    if rate is None:
        return None
    return max(0.0, min(1.0, rate))


def _normalize_alert_risk_level(value: Any, risk_score: Optional[float]) -> str:
    level = _coerce_string(value, "").lower()
    if level in VALID_RISK_LEVELS:
        return level
    if risk_score is None:
        return "low"
    if risk_score >= 70.0:
        return "high"
    if risk_score >= 35.0:
        return "medium"
    return "low"


async def _dispatch_user_alert_if_needed(
    user_id: str,
    task_id: str,
    operation: str,
    result: Dict[str, Any],
) -> Dict[str, Any]:
    if operation not in {"analyze_logs", "search_patterns"}:
        return {
            "evaluated": False,
            "delivery_attempted": False,
            "reason": "unsupported_operation",
        }

    if not isinstance(result, dict):
        return {
            "evaluated": False,
            "delivery_attempted": False,
            "reason": "invalid_result_payload",
        }

    conn_state = _state.user_connections.get(user_id, {})
    registration_config = (
        conn_state.get("registration_config", {})
        if isinstance(conn_state.get("registration_config"), dict)
        else {}
    )
    alert_threshold = _normalize_alert_threshold(registration_config.get("alert_threshold"))

    risk_score = _normalize_alert_risk_score(result.get("risk_score"))
    if risk_score is None:
        return {
            "evaluated": True,
            "delivery_attempted": False,
            "reason": "missing_risk_score",
            "threshold": alert_threshold,
            "threshold_scale": "0-100",
        }

    if risk_score < float(alert_threshold):
        return {
            "evaluated": True,
            "delivery_attempted": False,
            "reason": "below_threshold",
            "threshold": alert_threshold,
            "risk_score": round(risk_score, 2),
            "threshold_scale": "0-100",
        }

    user_endpoint = _coerce_string(conn_state.get("user_endpoint", ""), "")
    if not user_endpoint:
        return {
            "evaluated": True,
            "delivery_attempted": False,
            "reason": "missing_user_endpoint",
            "threshold": alert_threshold,
            "risk_score": round(risk_score, 2),
            "threshold_scale": "0-100",
        }

    risk_level = _normalize_alert_risk_level(result.get("risk_level"), risk_score)
    error_rate = _normalize_alert_error_rate(result.get("error_rate"))
    suspicious_events = (
        result.get("suspicious_events")
        if isinstance(result.get("suspicious_events"), list)
        else []
    )
    source = _coerce_string(result.get("source", "unknown"), "unknown")
    summary = _coerce_string(result.get("summary", ""), "")
    matched_lines = max(0, _coerce_int(result.get("matched_lines")) or 0)
    analyzed_lines = max(
        0,
        _coerce_int(result.get("analyzed_lines", result.get("searched_lines"))) or 0,
    )

    alert_payload = {
        "agent_id": "loganalyzer-agent",
        "status": "security_alert",
        "message": (
            f"{operation} produced risk {risk_level} ({risk_score:.1f}) for {source}"
        ),
        "timestamp": _now_iso(),
        "alert": {
            "task_id": task_id,
            "operation": operation,
            "source": source,
            "summary": summary,
            "risk_level": risk_level,
            "risk_score": round(risk_score, 2),
            "error_rate": (
                round(error_rate, 4) if error_rate is not None else None
            ),
            "matched_lines": matched_lines,
            "analyzed_lines": analyzed_lines,
            "suspicious_events_count": len(suspicious_events),
            "severity_counts": (
                result.get("severity_counts")
                if isinstance(result.get("severity_counts"), dict)
                else {}
            ),
        },
    }

    async with _state._connection_lock:
        current_conn_state = _state.user_connections.get(user_id, {})

    current_status = _coerce_string(current_conn_state.get("status", ""), "")
    current_user_endpoint = _coerce_string(
        current_conn_state.get("user_endpoint", ""),
        "",
    )
    if current_status != "connected" or not current_user_endpoint:
        return {
            "evaluated": True,
            "delivery_attempted": False,
            "reason": "inactive_connection",
            "threshold": alert_threshold,
            "risk_score": round(risk_score, 2),
            "threshold_scale": "0-100",
        }

    await _post_desktop_connection_event(current_user_endpoint, alert_payload)
    return {
        "evaluated": True,
        "delivery_attempted": True,
        "reason": "threshold_exceeded",
        "threshold": alert_threshold,
        "risk_score": round(risk_score, 2),
        "risk_level": risk_level,
        "threshold_scale": "0-100",
    }


# ---------------------------------------------------------------------------
# Request normalization
# ---------------------------------------------------------------------------


def _normalize_task_request(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize and validate a raw /task request payload."""
    raw_task_id = _coerce_string(payload.get("task_id", ""))
    if not raw_task_id or not TASK_ID_PATTERN.match(raw_task_id):
        raw_task_id = f"task-{int(time.time() * 1000)}"

    legacy_data = payload.get("data") if isinstance(payload.get("data"), dict) else {}

    params = payload.get("parameters", {})
    if not isinstance(params, dict):
        params = {}

    if legacy_data:
        merged = dict(legacy_data)
        merged.update(params)
        params = merged

    operation = _coerce_string(payload.get("operation", ""), "")
    if not operation:
        operation = "analyze_logs"

    priority = _coerce_string(payload.get("priority", "normal"), "normal").lower()
    timeout_value = _coerce_int(payload.get("timeout"))
    if timeout_value is not None and timeout_value <= 0:
        timeout_value = None  # treat non-positive timeout as "no timeout"
    execution_mode = _coerce_string(
        payload.get("execution_mode", payload.get("mode", "remote_only")),
        "remote_only",
    ).lower()
    if execution_mode not in SUPPORTED_EXECUTION_MODES:
        execution_mode = "remote_only"

    from .utils import _canonical_user_id  # minor deferred import to avoid any cycles
    return {
        "task_id": raw_task_id,
        "operation": operation,
        "parameters": params,
        "user_id": _canonical_user_id(payload.get("user_id")),
        "priority": priority,
        "async_mode": _coerce_bool(
            payload.get("async", payload.get("async_mode", False)),
            default=False,
        ),
        "timeout": timeout_value,
        "execution_mode": execution_mode,
        "bridge_required": _coerce_bool(
            payload.get("bridge_required", False), default=False
        ),
        "legacy_mode": bool(legacy_data) and "operation" not in payload,
    }


# ---------------------------------------------------------------------------
# Core operation execution
# ---------------------------------------------------------------------------


def _detect_event_log_request(parameters: Dict[str, Any]) -> tuple[str, str]:
    """Return ``(event_source_value, canonical_channel)`` for the request.

    ``event_source_value`` is whatever the caller passed in (so we can echo it
    back in error messages), and ``canonical_channel`` is the wevtutil channel
    name once resolved — empty when neither ``event_source`` nor ``source``
    matches a known Windows Event Log alias.
    """
    raw = _coerce_string(parameters.get("event_source", ""), "")
    if not raw:
        raw = _coerce_string(parameters.get("source", ""), "")
    return raw, resolve_windows_event_channel(raw)


def _reject_event_log_remote_only(
    parameters: Dict[str, Any], operation: str
) -> None:
    """Raise INVALID_PARAMETER for event-log requests that hit the remote path.

    The remote-only execution path runs inside the agent server (Linux
    container) which cannot call ``wevtutil`` / ``Get-WinEvent``. Surfacing
    a structured retryable error lets MindAI flip ``execution_mode`` to
    ``local_preferred`` and rerun, instead of getting a misleading shallow
    success or an opaque ``TASK_EXECUTION_ERROR``.
    """
    raw, channel = _detect_event_log_request(parameters)
    if not channel:
        return
    raise InvalidTaskParameterError(
        (
            f"event_source={raw!r} resolves to Windows Event Log channel "
            f"{channel!r}, which can only be queried by the local bridge. "
            "Re-send with execution_mode='local_preferred' (and ensure the "
            "bridge is connected on a Windows host)."
        ),
        field="parameters.event_source",
        code="EVENT_LOG_HOST_UNSUPPORTED",
    )


def _reject_instruction_content(
    parameters: Dict[str, Any], content: str, operation: str
) -> None:
    """Refuse requests that pass the user prompt as ``content`` for an event log.

    MindAI's failure mode in production was to forward the user's natural-
    language request (e.g. "Search the Windows Security event log for
    privilege escalation events in the last 12 hours.") as the ``content``
    field. The agent then "analysed" 1 line — the prompt itself — and
    returned a fake-success envelope. Detect that shape and refuse with a
    structured retryable error so the orchestrator rebuilds the request
    with ``event_source`` + ``lookback_seconds``.
    """
    raw, channel = _detect_event_log_request(parameters)
    if not channel:
        return
    if not content or not looks_like_instruction_text(content):
        return
    raise InvalidTaskParameterError(
        (
            f"'content' looks like the user's request text rather than real "
            f"log records (source resolves to event-log channel {channel!r}). "
            "For Windows event-log analysis send "
            "event_source + lookback_seconds with "
            "execution_mode='local_preferred' and DO NOT pass the prompt as "
            "'content'."
        ),
        field="parameters.content",
        code="INSTRUCTION_TEXT_AS_CONTENT",
    )


def _normalize_lookback_seconds(value: Any) -> Optional[int]:
    """Clamp lookback_seconds to [60, 30 days] or return None when unset."""
    parsed = _coerce_int(value)
    if parsed is None or parsed <= 0:
        return None
    return max(60, min(60 * 60 * 24 * 30, parsed))


def _normalize_event_max(value: Any, default_value: int = 1000) -> int:
    parsed = _coerce_int(value)
    if parsed is None or parsed <= 0:
        return default_value
    return max(1, min(5000, parsed))


async def _execute_operation(
    task_id: str, operation: str, parameters: Dict[str, Any]
) -> Dict[str, Any]:
    """Execute a single operation and return the structured result.

    File reads, regex compilation, line iteration, and severity scoring all
    block — they are dispatched to the default thread executor so the
    FastAPI event loop is never stalled by a large log file.
    """
    if operation == "analyze_logs":
        _ = task_id
        # Detect-and-reject ordering matters here:
        #   1. INSTRUCTION_TEXT_AS_CONTENT (most specific — the request is
        #      structurally wrong regardless of execution_mode).
        #   2. EVENT_LOG_HOST_UNSUPPORTED (the request is structurally fine
        #      but cannot run on the remote-only path).
        # Without (1) running first the orchestrator gets the less-actionable
        # "flip execution_mode" hint when the real fix is to drop the prompt
        # text it stuffed into 'content'.
        _reject_instruction_content(
            parameters, _coerce_string(parameters.get("content", ""), ""), operation
        )
        _reject_event_log_remote_only(parameters, operation)
        source = _coerce_string(parameters.get("source", "manual_input"), "manual_input")
        severity_threshold = (
            _coerce_string(parameters.get("severity_threshold", ""), "").lower()
        )
        if severity_threshold and severity_threshold not in VALID_SEVERITY_THRESHOLDS:
            raise InvalidTaskParameterError(
                f"severity_threshold must be one of {sorted(VALID_SEVERITY_THRESHOLDS)}",
                field="parameters.severity_threshold",
            )
        log_path = _coerce_string(parameters.get("log_path", ""), "")
        encoding = _coerce_string(parameters.get("encoding", "utf-8"), "utf-8")
        max_lines = _normalize_max_lines(parameters.get("max_lines"), default_value=1000)
        content = _coerce_string(parameters.get("content", ""), "")

        if encoding:
            try:
                codecs.lookup(encoding)
            except LookupError:
                raise InvalidTaskParameterError(
                    f"unsupported encoding: {encoding!r}",
                    field="parameters.encoding",
                )

        allowed_roots = [
            r for r in (parameters.get("allowed_roots") or [])
            if isinstance(r, str) and r.strip()
        ]
        if log_path and allowed_roots:
            resolved = str(pathlib.Path(log_path).resolve())
            if not any(
                resolved.startswith(str(pathlib.Path(root).resolve()))
                for root in allowed_roots
            ):
                raise InvalidTaskParameterError(
                    f"log_path is outside allowed directories: {log_path!r}",
                    field="parameters.log_path",
                )

        if not content and log_path:
            if not os.path.exists(log_path):
                raise InvalidTaskParameterError(
                    f"log_path does not exist: {log_path}",
                    field="parameters.log_path",
                )
            if not os.path.isfile(log_path):
                raise InvalidTaskParameterError(
                    f"log_path is not a file: {log_path}",
                    field="parameters.log_path",
                )
            loop = asyncio.get_event_loop()
            content = await loop.run_in_executor(
                None,
                lambda: _read_text_with_limits(
                    log_path, encoding=encoding, max_lines=max_lines,
                ),
            )
            if source == "manual_input":
                source = os.path.basename(log_path) or "local_file"

        if not content:
            raise InvalidTaskParameterError(
                "Either 'content' or 'log_path' must be provided for analyze_logs",
                field="parameters.content",
                code="MISSING_REQUIRED_PARAMETER",
            )

        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            None,
            lambda: _analyze_log_content(
                source=source,
                content=content,
                severity_threshold=severity_threshold,
                log_path=log_path,
            ),
        )

    if operation == "search_patterns":
        _ = task_id
        # Same ordering as analyze_logs — instruction-text first, then
        # remote-host capability check.
        _reject_instruction_content(
            parameters, _coerce_string(parameters.get("content", ""), ""), operation
        )
        _reject_event_log_remote_only(parameters, operation)
        source = _coerce_string(parameters.get("source", "manual_input"), "manual_input")
        severity_threshold = (
            _coerce_string(parameters.get("severity_threshold", ""), "").lower()
        )
        if severity_threshold and severity_threshold not in VALID_SEVERITY_THRESHOLDS:
            # Surface as a retryable INVALID_PARAMETER (matching analyze_logs)
            # instead of a bare ValueError that maps to TASK_EXECUTION_ERROR
            # and burns AI-classification budget.
            raise InvalidTaskParameterError(
                f"severity_threshold must be one of {sorted(VALID_SEVERITY_THRESHOLDS)}",
                field="parameters.severity_threshold",
            )
        log_path = _coerce_string(parameters.get("log_path", ""), "")
        encoding = _coerce_string(parameters.get("encoding", "utf-8"), "utf-8")
        max_lines = _normalize_max_lines(parameters.get("max_lines"), default_value=1000)
        content = _coerce_string(parameters.get("content", ""), "")
        pattern = _coerce_string(parameters.get("pattern", ""), "")
        pattern_mode = (
            _coerce_string(parameters.get("pattern_mode", "text"), "text").lower()
        )
        case_sensitive = _coerce_bool(
            parameters.get("case_sensitive", False), default=False
        )

        # Accept ``patterns`` (list) as a multi-keyword alias. Combined into a
        # single regex alternation so the downstream search uses one pass; we
        # auto-upgrade pattern_mode to ``regex`` because text-mode AND-search
        # would force the user to write a regex anyway.
        patterns_raw = parameters.get("patterns")
        patterns_list: list[str] = []
        if isinstance(patterns_raw, (list, tuple)):
            for entry in patterns_raw:
                text_entry = _coerce_string(entry, "")
                if text_entry:
                    patterns_list.append(text_entry)
        elif isinstance(patterns_raw, str) and patterns_raw.strip():
            for chunk in patterns_raw.split(","):
                text_entry = chunk.strip()
                if text_entry:
                    patterns_list.append(text_entry)

        if not pattern and patterns_list:
            if pattern_mode == "text":
                # Convert each text term to a literal-regex chunk, then OR.
                pattern = "|".join(re.escape(p) for p in patterns_list)
            else:
                pattern = "|".join(f"(?:{p})" for p in patterns_list)
            pattern_mode = "regex"
        elif pattern and patterns_list and pattern_mode == "regex":
            # Honour both explicit pattern AND patterns list: union them.
            pattern = "|".join([f"(?:{pattern})", *(f"(?:{p})" for p in patterns_list)])

        if pattern_mode not in {"text", "regex"}:
            raise InvalidTaskParameterError(
                "pattern_mode must be either 'text' or 'regex'",
                field="parameters.pattern_mode",
            )
        if not pattern:
            raise InvalidTaskParameterError(
                "'pattern' or 'patterns' is required for search_patterns",
                field="parameters.pattern",
                code="MISSING_REQUIRED_PARAMETER",
            )
        if pattern_mode == "regex":
            try:
                re.compile(pattern)
            except re.error as exc:
                raise InvalidTaskParameterError(
                    f"invalid regex pattern: {exc}",
                    field="parameters.pattern",
                )

        if encoding:
            try:
                codecs.lookup(encoding)
            except LookupError:
                raise InvalidTaskParameterError(
                    f"unsupported encoding: {encoding!r}",
                    field="parameters.encoding",
                )

        allowed_roots = [
            r for r in (parameters.get("allowed_roots") or [])
            if isinstance(r, str) and r.strip()
        ]
        if log_path and allowed_roots:
            resolved = str(pathlib.Path(log_path).resolve())
            if not any(
                resolved.startswith(str(pathlib.Path(root).resolve()))
                for root in allowed_roots
            ):
                raise InvalidTaskParameterError(
                    f"log_path is outside allowed directories: {log_path!r}",
                    field="parameters.log_path",
                )

        if not content and log_path:
            if not os.path.exists(log_path):
                raise InvalidTaskParameterError(
                    f"log_path does not exist: {log_path}",
                    field="parameters.log_path",
                )
            if not os.path.isfile(log_path):
                raise InvalidTaskParameterError(
                    f"log_path is not a file: {log_path}",
                    field="parameters.log_path",
                )
            loop = asyncio.get_event_loop()
            content = await loop.run_in_executor(
                None,
                lambda: _read_text_with_limits(
                    log_path, encoding=encoding, max_lines=max_lines,
                ),
            )
            if source == "manual_input":
                source = os.path.basename(log_path) or "local_file"

        if not content:
            raise InvalidTaskParameterError(
                "Either 'content' or 'log_path' must be provided for search_patterns",
                field="parameters.content",
                code="MISSING_REQUIRED_PARAMETER",
            )

        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            None,
            lambda: _search_pattern_content(
                source=source,
                content=content,
                pattern=pattern,
                pattern_mode=pattern_mode,
                case_sensitive=case_sensitive,
                severity_threshold=severity_threshold,
                log_path=log_path,
            ),
        )

    if operation == "list_log_files":
        # Discovery operation: enumerate log files under the user's
        # registered log_directory (or any explicit path that lives inside
        # the connection's allowed_roots). Returns lightweight metadata so
        # MindAI can chain a later analyze_logs / search_patterns step
        # without inventing paths the bridge would refuse.
        _ = task_id
        path_raw = _coerce_string(parameters.get("path", ""), "")
        recursive = _coerce_bool(parameters.get("recursive", False), default=False)
        max_files = _coerce_int(parameters.get("max_files"))
        if max_files is None or max_files <= 0:
            max_files = 200
        max_files = max(1, min(2000, max_files))

        # Pattern filter for filenames — defaults to common log extensions.
        suffix_filter_raw = parameters.get("extensions")
        if isinstance(suffix_filter_raw, str) and suffix_filter_raw.strip():
            suffixes = [
                s.strip().lower().lstrip(".")
                for s in suffix_filter_raw.split(",")
                if s.strip()
            ]
        elif isinstance(suffix_filter_raw, (list, tuple)):
            suffixes = [
                str(s).strip().lower().lstrip(".")
                for s in suffix_filter_raw
                if str(s).strip()
            ]
        else:
            suffixes = ["log", "txt", "out", "err"]

        allowed_roots = [
            r for r in (parameters.get("allowed_roots") or [])
            if isinstance(r, str) and r.strip()
        ]

        # Resolve target directory: explicit path > allowed_roots[0] > caller
        # error. We never browse the host filesystem at large.
        if path_raw:
            target_dir = pathlib.Path(path_raw).expanduser().resolve()
        elif allowed_roots:
            target_dir = pathlib.Path(allowed_roots[0]).expanduser().resolve()
        else:
            raise InvalidTaskParameterError(
                "list_log_files requires either 'path' or a connection-bound "
                "log_directory / allowed_roots — none were provided.",
                field="parameters.path",
                code="MISSING_REQUIRED_PARAMETER",
            )

        if allowed_roots:
            resolved = str(target_dir)
            if not any(
                resolved.startswith(str(pathlib.Path(root).expanduser().resolve()))
                for root in allowed_roots
            ):
                raise InvalidTaskParameterError(
                    f"path is outside allowed directories: {target_dir!s}",
                    field="parameters.path",
                )

        if not target_dir.exists():
            raise InvalidTaskParameterError(
                f"path does not exist: {target_dir!s}",
                field="parameters.path",
            )
        if not target_dir.is_dir():
            raise InvalidTaskParameterError(
                f"path is not a directory: {target_dir!s}",
                field="parameters.path",
            )

        loop = asyncio.get_event_loop()

        def _scan_dir() -> Dict[str, Any]:
            entries: list[Dict[str, Any]] = []
            iterator = target_dir.rglob("*") if recursive else target_dir.iterdir()
            total_seen = 0
            for entry in iterator:
                total_seen += 1
                if len(entries) >= max_files:
                    break
                try:
                    if not entry.is_file():
                        continue
                    suffix = entry.suffix.lower().lstrip(".")
                    if suffixes and suffix not in suffixes:
                        continue
                    stat = entry.stat()
                    entries.append(
                        {
                            "name": entry.name,
                            "path": str(entry),
                            "size_bytes": int(stat.st_size),
                            "modified_at": (
                                datetime.fromtimestamp(
                                    stat.st_mtime, tz=timezone.utc
                                ).isoformat()
                                if stat.st_mtime is not None
                                else _now_iso()
                            ),
                            "extension": suffix,
                        }
                    )
                except (OSError, PermissionError):
                    continue
            return {"entries": entries, "total_seen": total_seen}

        scan = await loop.run_in_executor(None, _scan_dir)
        entries = scan["entries"]
        # Sort: most recently modified first so the user gets the relevant
        # files at the top of the list.
        entries.sort(key=lambda item: item.get("modified_at", ""), reverse=True)
        total_size = sum(int(e.get("size_bytes", 0)) for e in entries)

        return {
            "processed": True,
            "operation": "list_log_files",
            "path": str(target_dir),
            "recursive": recursive,
            "extension_filter": suffixes,
            "max_files": max_files,
            "total_files": len(entries),
            "total_size_bytes": total_size,
            "files": entries,
            "evidence": {
                "operation": "list_log_files",
                "path": str(target_dir),
                "recursive": recursive,
                "extension_filter": suffixes,
                "total_files": len(entries),
                "total_size_bytes": total_size,
                "had_input": True,
                "scope_truncated": len(entries) >= max_files,
            },
            "execution_path": "remote",
        }

    if operation == "health_check":
        check_type = _coerce_string(
            parameters.get("check_type", "quick"), "quick"
        ).lower()
        if check_type not in VALID_CHECK_TYPES:
            raise InvalidTaskParameterError(
                f"check_type must be one of {sorted(VALID_CHECK_TYPES)}",
                field="parameters.check_type",
            )
        from .database import _database_is_healthy
        from .registration import _current_service_status
        result: Dict[str, Any] = {
            "status": _current_service_status(),
            "check_type": check_type,
            "components": {
                "database": "healthy" if _database_is_healthy() else "unhealthy",
                "registration": (
                    "healthy" if _state.registration_state["registered"] else "degraded"
                ),
            },
            "timestamp": _now_iso(),
        }
        if check_type == "full":
            import platform
            import shutil
            _, _, disk_free = shutil.disk_usage("/")
            result["diagnostics"] = {
                "python_version": platform.python_version(),
                "platform": platform.system(),
                "task_queue_depth": sum(
                    1 for t in _state.task_store.values()
                    if t.get("status") == "queued"
                ),
                "local_bridge_jobs_pending": len(_state.local_bridge_jobs),
                "disk_free_mb": round(disk_free / (1024 * 1024), 1),
            }
        return result

    raise ValueError(f"Unsupported operation: {operation}")


# ---------------------------------------------------------------------------
# Async task runner
# ---------------------------------------------------------------------------


async def _run_async_task(
    user_id: str,
    task_id: str,
    operation: str,
    parameters: Dict[str, Any],
    timeout: Optional[int] = None,
) -> None:
    started_at = _now_iso()
    async with _state._task_lock:
        _state.task_store[task_id]["status"] = "processing"
        _state.task_store[task_id]["progress"] = 10
        _state.task_store[task_id]["started_at"] = started_at
        _state.task_store[task_id]["updated_at"] = started_at

    started_perf = time.perf_counter()
    timeout_secs = float(timeout) if timeout and timeout > 0 else None
    try:
        await asyncio.sleep(0.1)
        if timeout_secs:
            result = await asyncio.wait_for(
                _execute_operation(task_id, operation, parameters),
                timeout=timeout_secs,
            )
        else:
            result = await _execute_operation(task_id, operation, parameters)
        alert_dispatch = await _dispatch_user_alert_if_needed(
            user_id=user_id,
            task_id=task_id,
            operation=operation,
            result=result,
        )
        completed_at = _now_iso()
        async with _state._task_lock:
            _state.task_store[task_id]["status"] = "completed"
            _state.task_store[task_id]["progress"] = 100
            _state.task_store[task_id]["result"] = result
            _state.task_store[task_id]["alert_dispatch"] = alert_dispatch
            _state.task_store[task_id]["updated_at"] = completed_at
        _state.task_metrics["successful_tasks"] += 1
    except asyncio.CancelledError:
        async with _state._task_lock:
            task_state = _state.task_store.get(task_id, {})
            if str(task_state.get("status", "")).lower() != "cancelled":
                _state.task_store[task_id]["status"] = "cancelled"
                _state.task_store[task_id]["progress"] = 100
                _state.task_store[task_id]["updated_at"] = _now_iso()
        raise
    except asyncio.TimeoutError:
        async with _state._task_lock:
            _state.task_store[task_id]["status"] = "failed"
            _state.task_store[task_id]["progress"] = 100
            _state.task_store[task_id]["error"] = {
                "code": "TASK_TIMEOUT",
                "message": f"Task timed out after {timeout_secs:.0f}s",
            }
            _state.task_store[task_id]["updated_at"] = _now_iso()
        _state.task_metrics["failed_tasks"] += 1
    except InvalidTaskParameterError as exc:
        # Same mapping as the sync path: surface fixable input problems as
        # INVALID_PARAMETER/MISSING_REQUIRED_PARAMETER so polling clients see
        # a retryable code instead of TASK_EXECUTION_ERROR.
        param_error: Dict[str, Any] = {
            "code": getattr(exc, "code", "INVALID_PARAMETER"),
            "message": str(exc),
        }
        field_hint = getattr(exc, "field", None)
        if field_hint:
            param_error["field"] = field_hint
        async with _state._task_lock:
            _state.task_store[task_id]["status"] = "failed"
            _state.task_store[task_id]["progress"] = 100
            _state.task_store[task_id]["error"] = param_error
            _state.task_store[task_id]["updated_at"] = _now_iso()
        _state.task_metrics["failed_tasks"] += 1
    except Exception as exc:  # pragma: no cover - defensive guard
        async with _state._task_lock:
            _state.task_store[task_id]["status"] = "failed"
            _state.task_store[task_id]["progress"] = 100
            _state.task_store[task_id]["error"] = {
                "code": "TASK_EXECUTION_ERROR",
                "message": str(exc),
            }
            _state.task_store[task_id]["updated_at"] = _now_iso()
        _state.task_metrics["failed_tasks"] += 1
    finally:
        _state.async_task_handles.pop(task_id, None)
        _state.task_metrics["total_exec_time_seconds"] += max(
            0.0, time.perf_counter() - started_perf
        )


# ---------------------------------------------------------------------------
# Local bridge job flow
# ---------------------------------------------------------------------------


def _result_summary_from_local_payload(
    task_id: str,
    operation: str,
    payload: Dict[str, Any],
) -> Dict[str, Any]:
    """Build a normalized result dict from a local bridge job result payload."""
    if operation == "analyze_logs":
        source = _coerce_string(payload.get("source", "local_log"), "local_log")
        analyzed_lines = max(0, _coerce_int(payload.get("analyzed_lines")) or 0)
        matched_lines = max(0, _coerce_int(payload.get("matched_lines")) or 0)
        severity_threshold = _coerce_string(payload.get("severity_threshold", ""), "")
        log_path = _coerce_string(payload.get("log_path", ""), "")
        summary_text = _coerce_string(payload.get("summary", ""), "")
        severity_counts = (
            payload.get("severity_counts")
            if isinstance(payload.get("severity_counts"), dict)
            else {}
        )
        pattern_counts = (
            payload.get("pattern_counts")
            if isinstance(payload.get("pattern_counts"), dict)
            else {}
        )
        suspicious_events = (
            payload.get("suspicious_events")
            if isinstance(payload.get("suspicious_events"), list)
            else []
        )
        top_signatures = (
            payload.get("top_signatures")
            if isinstance(payload.get("top_signatures"), list)
            else []
        )
        timeline = (
            payload.get("timeline")
            if isinstance(payload.get("timeline"), dict)
            else {}
        )
        risk_level = _coerce_string(payload.get("risk_level", ""), "")
        risk_score = _normalize_alert_risk_score(payload.get("risk_score"))
        error_rate = _normalize_alert_error_rate(payload.get("error_rate"))
        risk_level = _normalize_alert_risk_level(risk_level, risk_score)
        _insert_log_entry(
            source=source,
            content=summary_text or f"Local analysis result for {source}",
            severity_threshold=severity_threshold,
            analyzed_lines=analyzed_lines,
            matched_lines=matched_lines,
            log_path=log_path,
            raw_result=payload,
        )
        _state.task_metrics["log_records_processed"] += analyzed_lines
        return {
            "processed": True,
            "source": source,
            "log_path": log_path,
            "analyzed_lines": analyzed_lines,
            "matched_lines": matched_lines,
            "severity_threshold": severity_threshold,
            "severity_counts": severity_counts,
            "pattern_counts": pattern_counts,
            "suspicious_events": suspicious_events,
            "top_signatures": top_signatures,
            "timeline": timeline,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "error_rate": error_rate,
            "summary": summary_text,
            "log_count": _log_count(),
            "evidence": {
                "operation": "analyze_logs",
                "source": source,
                "log_path": log_path,
                "analyzed_lines": analyzed_lines,
                "matched_lines": matched_lines,
                "severity_counts": severity_counts,
                "suspicious_events_count": len(suspicious_events),
                "risk_score": risk_score,
                "risk_level": risk_level,
                "had_input": analyzed_lines > 0,
                "data_source_type": _coerce_string(
                    payload.get("data_source_type", ""), ""
                ) or ("windows_event_log" if _coerce_string(
                    payload.get("event_log_channel", ""), ""
                ) else ("file" if log_path else "content")),
                "event_log_channel": _coerce_string(
                    payload.get("event_log_channel", ""), ""
                ),
                "lookback_seconds": payload.get("lookback_seconds"),
                "events_retrieved": _coerce_int(
                    payload.get("events_retrieved", analyzed_lines)
                ) or analyzed_lines,
                "time_range_start": _coerce_string(
                    payload.get("time_range_start", ""), ""
                ),
                "time_range_end": _coerce_string(
                    payload.get("time_range_end", ""), ""
                ),
                "authoritative": bool(
                    payload.get("authoritative", analyzed_lines > 0)
                ),
            },
            "execution_path": "local_bridge",
        }

    if operation == "search_patterns":
        source = _coerce_string(payload.get("source", "local_log"), "local_log")
        log_path = _coerce_string(payload.get("log_path", ""), "")
        summary_text = _coerce_string(payload.get("summary", ""), "")
        pattern = _coerce_string(payload.get("pattern", ""), "")
        pattern_mode = _coerce_string(payload.get("pattern_mode", "text"), "text")
        case_sensitive = _coerce_bool(payload.get("case_sensitive", False), default=False)
        searched_lines = max(0, _coerce_int(payload.get("searched_lines")) or 0)
        matched_lines = max(0, _coerce_int(payload.get("matched_lines")) or 0)
        severity_threshold = _coerce_string(payload.get("severity_threshold", ""), "")
        severity_counts = (
            payload.get("severity_counts")
            if isinstance(payload.get("severity_counts"), dict)
            else {}
        )
        pattern_counts = (
            payload.get("pattern_counts")
            if isinstance(payload.get("pattern_counts"), dict)
            else {}
        )
        suspicious_events = (
            payload.get("suspicious_events")
            if isinstance(payload.get("suspicious_events"), list)
            else []
        )
        top_signatures = (
            payload.get("top_signatures")
            if isinstance(payload.get("top_signatures"), list)
            else []
        )
        timeline = (
            payload.get("timeline")
            if isinstance(payload.get("timeline"), dict)
            else {}
        )
        matches = (
            payload.get("matches")
            if isinstance(payload.get("matches"), list)
            else []
        )
        risk_level = _coerce_string(payload.get("risk_level", ""), "")
        risk_score = _normalize_alert_risk_score(payload.get("risk_score"))
        error_rate = _normalize_alert_error_rate(payload.get("error_rate"))
        risk_level = _normalize_alert_risk_level(risk_level, risk_score)
        _insert_log_entry(
            source=source,
            content=summary_text or f"Local pattern search result for {source}",
            severity_threshold=severity_threshold,
            analyzed_lines=searched_lines,
            matched_lines=matched_lines,
            log_path=log_path,
            raw_result=payload,
        )
        _state.task_metrics["log_records_processed"] += searched_lines
        return {
            "processed": True,
            "task_id": task_id,
            "source": source,
            "log_path": log_path,
            "pattern": pattern,
            "pattern_mode": pattern_mode,
            "case_sensitive": case_sensitive,
            "searched_lines": searched_lines,
            "matched_lines": matched_lines,
            "matches": matches,
            "severity_threshold": severity_threshold,
            "severity_counts": severity_counts,
            "pattern_counts": pattern_counts,
            "suspicious_events": suspicious_events,
            "top_signatures": top_signatures,
            "timeline": timeline,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "error_rate": error_rate,
            "summary": summary_text,
            "log_count": _log_count(),
            "evidence": {
                "operation": "search_patterns",
                "source": source,
                "log_path": log_path,
                "pattern": pattern,
                "pattern_mode": pattern_mode,
                "case_sensitive": case_sensitive,
                "searched_lines": searched_lines,
                "matched_lines": matched_lines,
                "had_input": searched_lines > 0,
                "data_source_type": _coerce_string(
                    payload.get("data_source_type", ""), ""
                ) or ("windows_event_log" if _coerce_string(
                    payload.get("event_log_channel", ""), ""
                ) else ("file" if log_path else "content")),
                "event_log_channel": _coerce_string(
                    payload.get("event_log_channel", ""), ""
                ),
                "lookback_seconds": payload.get("lookback_seconds"),
                "events_retrieved": _coerce_int(
                    payload.get("events_retrieved", searched_lines)
                ) or searched_lines,
                "time_range_start": _coerce_string(
                    payload.get("time_range_start", ""), ""
                ),
                "time_range_end": _coerce_string(
                    payload.get("time_range_end", ""), ""
                ),
                "authoritative": bool(
                    payload.get("authoritative", searched_lines > 0)
                ),
            },
            "execution_path": "local_bridge",
        }

    if operation == "health_check":
        from .database import _database_is_healthy
        from .registration import _current_service_status
        return {
            "status": _current_service_status(),
            "components": {
                "database": "healthy" if _database_is_healthy() else "unhealthy",
                "registration": (
                    "healthy" if _state.registration_state["registered"] else "degraded"
                ),
                "bridge": "healthy",
            },
            "execution_path": "local_bridge",
            "timestamp": _now_iso(),
        }

    return {
        "processed": False,
        "execution_path": "local_bridge",
        "error_code": "UNSUPPORTED_OPERATION",
        "error_reason": f"Unsupported local operation: {operation}",
    }


async def _queue_local_bridge_task(
    req: Dict[str, Any], started_at: str
) -> Dict[str, Any]:
    """Queue a task for local bridge execution; return response dict with 'returned' flag."""
    task_id = req["task_id"]
    parameters = req["parameters"] if isinstance(req.get("parameters"), dict) else {}

    # Run the same instruction-text-as-content guard the remote path uses.
    # Without this, MindAI's "send the user prompt as content for an
    # event-log source" failure mode silently slips through to the bridge,
    # which then "analyses" the prompt itself and returns a fake 1-line
    # success — exactly the regression the production failures showed.
    operation = req.get("operation", "")
    if operation in {"analyze_logs", "search_patterns"}:
        try:
            _reject_instruction_content(
                parameters,
                _coerce_string(parameters.get("content", ""), ""),
                operation,
            )
        except InvalidTaskParameterError as exc:
            param_error: Dict[str, Any] = {
                "code": getattr(exc, "code", "INVALID_PARAMETER"),
                "message": str(exc),
            }
            field_hint = getattr(exc, "field", None)
            if field_hint:
                param_error["field"] = field_hint
            async with _state._task_lock:
                _record_task_state(
                    task_id,
                    {
                        "task_id": task_id,
                        "operation": operation,
                        "status": "failed",
                        "progress": 100,
                        "started_at": started_at,
                        "updated_at": _now_iso(),
                        "execution_path": "local_bridge",
                        "bridge_state": "ready",
                        "error": param_error,
                    },
                )
            _state.task_metrics["failed_tasks"] += 1
            return {
                "response": {
                    "status": "failed",
                    "task_id": task_id,
                    "operation": operation,
                    "error": param_error,
                    "message": "Task request rejected due to invalid parameters",
                    "execution_path": "local_bridge",
                    "bridge_state": "ready",
                    "started_at": started_at,
                    "completed_at": _now_iso(),
                },
                "returned": True,
            }

    # Always fetch connection state — used for both allowed_roots and log_directory injection.
    conn_state = _state.user_connections.get(req["user_id"], {})
    local_bridge_state = (
        conn_state.get("local_bridge", {}) if isinstance(conn_state, dict) else {}
    )

    if not parameters.get("allowed_roots"):
        default_allowed_roots = (
            local_bridge_state.get("allowed_roots", [])
            if isinstance(local_bridge_state, dict)
            else []
        )
        if isinstance(default_allowed_roots, list) and default_allowed_roots:
            parameters = dict(parameters)
            parameters["allowed_roots"] = default_allowed_roots

    # Inject the registered log_directory for file-based operations so the bridge
    # can (a) access files under that directory and (b) auto-resolve a bare filename
    # in `source` to a full path when neither `content` nor `log_path` is provided.
    registration_config = (
        conn_state.get("registration_config", {})
        if isinstance(conn_state, dict)
        and isinstance(conn_state.get("registration_config"), dict)
        else {}
    )
    log_directory = _coerce_string(registration_config.get("log_directory", ""), "")
    if log_directory and req.get("operation") in {
        "analyze_logs", "search_patterns", "list_log_files",
    }:
        parameters = dict(parameters)
        # Ensure log_directory is in allowed_roots so the bridge has permission to read it.
        existing_roots: list = list(parameters.get("allowed_roots") or [])
        if log_directory not in existing_roots:
            existing_roots.append(log_directory)
            parameters["allowed_roots"] = existing_roots
        # When the caller supplies a relative source filename but no explicit log_path
        # or inline content, resolve: log_path = log_directory / source. Skip this
        # when source/event_source resolves to a Windows Event Log channel — those
        # are queried via wevtutil/Get-WinEvent on the bridge, not via a file under
        # the registered log_directory.
        if req.get("operation") in {"analyze_logs", "search_patterns"}:
            source = _coerce_string(parameters.get("source", ""), "")
            event_source = _coerce_string(parameters.get("event_source", ""), "")
            log_path = _coerce_string(parameters.get("log_path", ""), "")
            content = _coerce_string(parameters.get("content", ""), "")
            event_channel = (
                resolve_windows_event_channel(event_source)
                or resolve_windows_event_channel(source)
            )
            if (
                not content
                and not log_path
                and source
                and not os.path.isabs(source)
                and not event_channel
            ):
                parameters["log_path"] = str(pathlib.Path(log_directory) / source)
        # For list_log_files, default the discovery path to the registered
        # log_directory when the caller did not supply one.
        if req.get("operation") == "list_log_files" and not _coerce_string(
            parameters.get("path", ""), ""
        ):
            parameters["path"] = log_directory

    bridge_job = {
        "job_id": task_id,
        "task_id": task_id,
        "operation": req["operation"],
        "parameters": parameters,
        "user_id": req["user_id"],
        "created_at": started_at,
        "status": "queued",
        "execution_path": "local_bridge",
    }
    async with _state._local_job_lock:
        _state.local_bridge_jobs[task_id] = bridge_job
    async with _state._task_lock:
        _record_task_state(
            task_id,
            {
                "task_id": task_id,
                "operation": req["operation"],
                "status": "queued",
                "progress": 0,
                "started_at": started_at,
                "updated_at": started_at,
                "execution_path": "local_bridge",
                "bridge_state": "queued",
            },
        )

    if req["async_mode"]:
        return {
            "response": JSONResponse(
                content={
                    "status": "queued",
                    "task_id": task_id,
                    "operation": req["operation"],
                    "message": "Task queued for local bridge execution",
                    "progress": 0,
                    "execution_path": "local_bridge",
                    "bridge_state": "queued",
                    "status_url": f"/task/status/{task_id}",
                    "started_at": started_at,
                },
                status_code=202,
            ),
            "returned": True,
        }

    deadline = time.monotonic() + float(LOCAL_BRIDGE_SYNC_WAIT_SECONDS)
    while time.monotonic() < deadline:
        async with _state._task_lock:
            task_state = _state.task_store.get(task_id, {})
            status_value = str(task_state.get("status", "")).lower()
            if status_value in {"completed", "failed", "invalid"}:
                response: Dict[str, Any] = {
                    "status": "success" if status_value == "completed" else status_value,
                    "task_id": task_id,
                    "operation": req["operation"],
                    "started_at": started_at,
                    "completed_at": task_state.get("updated_at", _now_iso()),
                    "execution_path": "local_bridge",
                    "bridge_state": task_state.get("bridge_state", "running"),
                }
                if "result" in task_state:
                    response["result"] = task_state["result"]
                if "error" in task_state:
                    response["error"] = task_state["error"]
                    response["status"] = "failed"
                if "alert_dispatch" in task_state:
                    response["alert_dispatch"] = task_state["alert_dispatch"]
                return {"response": response, "returned": True}
        await asyncio.sleep(0.2)

    async with _state._task_lock:
        _record_task_state(
            task_id,
            {
                "status": "failed",
                "progress": 100,
                "bridge_state": "unavailable",
                "updated_at": _now_iso(),
                "error": {
                    "code": "BRIDGE_TIMEOUT",
                    "message": "Timed out waiting for local bridge execution result",
                },
            },
        )
    return {
        "response": {
            "status": "failed",
            "task_id": task_id,
            "operation": req["operation"],
            "error": {
                "code": "BRIDGE_TIMEOUT",
                "message": "Timed out waiting for local bridge execution result",
            },
            "execution_path": "local_bridge",
            "bridge_state": "unavailable",
            "started_at": started_at,
            "completed_at": _now_iso(),
        },
        "returned": True,
    }
