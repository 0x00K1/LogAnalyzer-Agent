"""Job processor and background poll loop for remote-server job execution."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Dict

import httpx

from datetime import datetime, timedelta, timezone

from .alerts import _dispatch_alert_from_analysis
from .analyzer import (
    _allowed_path_check,
    _analyze_lines,
    _build_failed_result,
    _read_log_lines,
    _safe_max_lines,
)
from .config import POLL_INTERVAL_SECONDS
from .database import _clear_bridge_session
from .scheduler import _WINDOWS_EVENT_CHANNEL_MAP, _run_search_request
from .state import state
from .utils import _current_os, _merge_allowed_roots, _now_iso


# Aliases that resolve to a canonical Windows Event Log channel; the keys
# mirror what the server-side ``resolve_windows_event_channel`` accepts so
# the bridge agrees with the agent on which sources are event-log channels.
def _resolve_event_channel(value: str) -> str:
    if not value:
        return ""
    text = value.strip()
    if not text:
        return ""
    direct = _WINDOWS_EVENT_CHANNEL_MAP.get(text.lower())
    if direct:
        return direct
    for canonical in set(_WINDOWS_EVENT_CHANNEL_MAP.values()):
        if canonical.lower() == text.lower():
            return canonical
    return ""


def _safe_max_events(value: Any, default_value: int = 1000) -> int:
    try:
        parsed = int(value)
    except Exception:
        return default_value
    if parsed <= 0:
        return default_value
    return max(1, min(5000, parsed))


def _safe_lookback_seconds(value: Any) -> int:
    try:
        parsed = int(value)
    except Exception:
        return 3600
    if parsed <= 0:
        return 3600
    return max(60, min(60 * 60 * 24 * 30, parsed))


def _build_event_log_failure(
    code: str,
    message: str,
    channel: str,
    event_source_raw: str,
    lookback_seconds: int,
) -> Dict[str, Any]:
    return {
        "status": "failed",
        "error_message": message,
        "result": {
            "processed": False,
            "error_code": code,
            "error_reason": message,
            "event_source": event_source_raw,
            "event_log_channel": channel,
            "lookback_seconds": lookback_seconds,
            "execution_path": "local_bridge",
            "evidence": {
                "operation": "analyze_logs",
                "data_source_type": "windows_event_log",
                "event_log_channel": channel,
                "lookback_seconds": lookback_seconds,
                "events_retrieved": 0,
                "had_input": False,
                "authoritative": False,
            },
        },
    }


async def _process_job(job: Dict[str, Any]) -> Dict[str, Any]:
    operation = str(job.get("operation", ""))
    parameters = job.get("parameters") if isinstance(job.get("parameters"), dict) else {}

    if operation == "analyze_logs":
        source = str(parameters.get("source") or "local_log")
        severity_threshold = str(parameters.get("severity_threshold") or "").strip().lower()
        log_path = str(parameters.get("log_path") or "").strip()
        encoding = str(parameters.get("encoding") or "utf-8")
        max_lines = _safe_max_lines(parameters.get("max_lines", 1000))
        allowed_roots = _merge_allowed_roots(parameters.get("allowed_roots"))

        content = str(parameters.get("content") or "")

        # Windows Event Log path — analyse a live channel via wevtutil /
        # Get-WinEvent. Triggered when ``event_source`` (or a recognised
        # ``source`` alias) resolves to a known channel and the caller did
        # not also pass real content/log_path. This is the path that fixes
        # MindAI's "did not access actual event log data" failure mode for
        # analyze_logs requests.
        event_source_raw = str(parameters.get("event_source") or "").strip()
        if not event_source_raw and not content.strip() and not log_path:
            # Allow ``source`` to act as event_source when no other input was
            # supplied; otherwise the bare 'security' / 'defender' alias would
            # never reach the event-log path.
            event_source_raw = source
        event_channel = _resolve_event_channel(event_source_raw)
        if event_channel and not content.strip() and not log_path:
            lookback_seconds = _safe_lookback_seconds(
                parameters.get("lookback_seconds")
            )
            max_events = _safe_max_events(
                parameters.get("max_events"), default_value=max(max_lines, 1000)
            )
            if _current_os() != "windows":
                return _build_event_log_failure(
                    code="EVENT_LOG_HOST_UNSUPPORTED",
                    message=(
                        "Windows Event Log queries can only run on a Windows "
                        f"host; bridge OS is {_current_os()!r}."
                    ),
                    channel=event_channel,
                    event_source_raw=event_source_raw,
                    lookback_seconds=lookback_seconds,
                )
            from .collector import _query_windows_event_log  # noqa: PLC0415
            since_dt = datetime.now(tz=timezone.utc) - timedelta(seconds=lookback_seconds)
            since_iso = since_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            time_range_end = datetime.now(tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
            try:
                event_lines = _query_windows_event_log(
                    event_channel, max_events=max_events, since_iso=since_iso
                )
            except Exception as exc:
                return _build_event_log_failure(
                    code="EVENT_LOG_QUERY_FAILED",
                    message=f"Windows Event Log query failed: {exc}",
                    channel=event_channel,
                    event_source_raw=event_source_raw,
                    lookback_seconds=lookback_seconds,
                )
            analysis = _analyze_lines(
                event_lines, severity_threshold=severity_threshold
            )
            await _dispatch_alert_from_analysis(
                analysis,
                {
                    "source": event_channel,
                    "source_type": "windows_event_log",
                    "event_log_channel": event_channel,
                },
            )
            authoritative = len(event_lines) > 0
            result = {
                "processed": True,
                "source": event_channel,
                "log_path": "",
                "event_source": event_source_raw,
                "event_log_channel": event_channel,
                "lookback_seconds": lookback_seconds,
                "max_events": max_events,
                "data_source_type": "windows_event_log",
                "events_retrieved": len(event_lines),
                "time_range_start": since_iso,
                "time_range_end": time_range_end,
                "authoritative": authoritative,
                "severity_threshold": severity_threshold,
                "analyzed_lines": analysis["analyzed_lines"],
                "matched_lines": analysis["matched_lines"],
                "severity_counts": analysis["severity_counts"],
                "sample_matches": analysis["sample_matches"],
                "pattern_counts": analysis["pattern_counts"],
                "suspicious_events": analysis["suspicious_events"],
                "top_signatures": analysis["top_signatures"],
                "timeline": analysis["timeline"],
                "error_rate": analysis["error_rate"],
                "risk_score": analysis["risk_score"],
                "risk_level": analysis["risk_level"],
                "summary": (
                    f"Analyzed {analysis['analyzed_lines']} events from "
                    f"{event_channel} (lookback={lookback_seconds}s); "
                    f"matched {analysis['matched_lines']}, "
                    f"risk={analysis['risk_level']} "
                    f"({analysis['risk_score']:.1f})"
                ),
                "allowed_roots": allowed_roots,
                "execution_path": "local_bridge",
            }
            if not authoritative:
                # No events came back from the channel during the requested
                # window: surface a structured error so the orchestrator can
                # widen the lookback or re-check the channel name instead of
                # "0 findings" being mistaken for a clean bill of health.
                return {
                    "status": "failed",
                    "error_message": (
                        f"No events retrieved from {event_channel!r} in the "
                        f"last {lookback_seconds}s — channel may be empty, "
                        "permission-denied, or the lookback window too small."
                    ),
                    "result": {
                        **result,
                        "processed": False,
                        "error_code": "EVENT_LOG_QUERY_RETURNED_EMPTY",
                        "error_reason": (
                            f"No events retrieved from {event_channel!r} in "
                            f"the last {lookback_seconds}s."
                        ),
                        "evidence": {
                            "operation": "analyze_logs",
                            "data_source_type": "windows_event_log",
                            "event_log_channel": event_channel,
                            "lookback_seconds": lookback_seconds,
                            "events_retrieved": 0,
                            "analyzed_lines": 0,
                            "had_input": False,
                            "authoritative": False,
                        },
                    },
                }
            return {"status": "completed", "result": result}

        if content.strip():
            lines = [line for line in content.splitlines() if line.strip()]
            if max_lines:
                lines = lines[:max_lines]
        elif log_path:
            path_check = _allowed_path_check(log_path, allowed_roots)
            if not path_check.get("ok"):
                return _build_failed_result(
                    code=str(path_check.get("code", "PATH_ACCESS_DENIED")),
                    message=str(path_check.get("message", "Path access denied")),
                    log_path=log_path,
                    allowed_roots=allowed_roots,
                )
            resolved_path = str(path_check.get("path") or log_path)
            try:
                lines = _read_log_lines(resolved_path, encoding=encoding, max_lines=max_lines)
                if source == "local_log":
                    source = Path(resolved_path).name or source
                log_path = resolved_path
            except Exception as exc:
                return _build_failed_result(
                    code="FILE_READ_FAILED",
                    message=str(exc),
                    log_path=resolved_path,
                    allowed_roots=allowed_roots,
                )
        else:
            return _build_failed_result(
                code="MISSING_INPUT",
                message="Either content or log_path must be provided",
                log_path=log_path,
                allowed_roots=allowed_roots,
            )

        analysis = _analyze_lines(lines, severity_threshold=severity_threshold)
        await _dispatch_alert_from_analysis(
            analysis,
            {
                "source": source,
                "source_type": "job_analyze_logs",
                "log_path": log_path,
            },
        )
        result = {
            "processed": True,
            "source": source,
            "log_path": log_path,
            "data_source_type": "file" if log_path else "content",
            "events_retrieved": analysis["analyzed_lines"],
            "authoritative": analysis["analyzed_lines"] > 0,
            "severity_threshold": severity_threshold,
            "analyzed_lines": analysis["analyzed_lines"],
            "matched_lines": analysis["matched_lines"],
            "severity_counts": analysis["severity_counts"],
            "sample_matches": analysis["sample_matches"],
            "pattern_counts": analysis["pattern_counts"],
            "suspicious_events": analysis["suspicious_events"],
            "top_signatures": analysis["top_signatures"],
            "timeline": analysis["timeline"],
            "error_rate": analysis["error_rate"],
            "risk_score": analysis["risk_score"],
            "risk_level": analysis["risk_level"],
            "summary": (
                f"Analyzed {analysis['analyzed_lines']} lines from {source}; "
                f"matched {analysis['matched_lines']}, "
                f"risk={analysis['risk_level']} ({analysis['risk_score']:.1f})"
            ),
            "allowed_roots": allowed_roots,
            "execution_path": "local_bridge",
        }
        return {"status": "completed", "result": result}

    if operation == "search_patterns":
        severity_threshold = str(parameters.get("severity_threshold") or "").strip().lower()
        allowed_roots = _merge_allowed_roots(parameters.get("allowed_roots"))
        # Bubble event_source up to ``source`` so _run_search_request's
        # event-log alias path (which reads ``source``) can pick it up
        # without an API change. Keep both keys so downstream evidence is
        # still accurate.
        if parameters.get("event_source") and not parameters.get("source"):
            parameters = dict(parameters)
            parameters["source"] = parameters.get("event_source")
        try:
            search_result = _run_search_request(parameters, allowed_roots)
        except Exception as exc:
            return _build_failed_result(
                code="SEARCH_FAILED",
                message=str(exc),
                log_path=str(parameters.get("log_path") or ""),
                allowed_roots=allowed_roots,
            )

        analysis = (
            search_result.get("analysis", {})
            if isinstance(search_result.get("analysis"), dict)
            else {}
        )
        await _dispatch_alert_from_analysis(
            analysis,
            {
                "source": search_result.get("source"),
                "source_type": "job_search_patterns",
                "pattern": search_result.get("pattern"),
            },
        )
        searched_lines_count = int(search_result.get("searched_lines") or 0)
        # Echo through the data-source metadata that _run_search_request
        # already produced. ``data_source_type`` stays "windows_event_log"
        # only when the channel resolution actually happened — for file /
        # content / target-list searches it falls back to the right tag.
        result = {
            "processed": True,
            "source": search_result.get("source", "search_targets"),
            "log_path": str(parameters.get("log_path") or ""),
            "pattern": search_result.get("pattern"),
            "pattern_mode": search_result.get("pattern_mode"),
            "case_sensitive": search_result.get("case_sensitive"),
            "searched_lines": search_result.get("searched_lines"),
            "matched_lines": search_result.get("matched_lines"),
            "matches": search_result.get("matches", []),
            "data_source_type": search_result.get("data_source_type", ""),
            "event_source": search_result.get("event_source", ""),
            "event_log_channel": search_result.get("event_log_channel", ""),
            "lookback_seconds": search_result.get("lookback_seconds"),
            "events_retrieved": search_result.get(
                "events_retrieved", searched_lines_count
            ),
            "time_range_start": search_result.get("time_range_start", ""),
            "time_range_end": search_result.get("time_range_end", ""),
            "authoritative": bool(
                search_result.get("authoritative", searched_lines_count > 0)
            ),
            "severity_threshold": severity_threshold,
            "severity_counts": analysis.get("severity_counts", {}),
            "pattern_counts": analysis.get("pattern_counts", {}),
            "suspicious_events": analysis.get("suspicious_events", []),
            "top_signatures": analysis.get("top_signatures", []),
            "timeline": analysis.get("timeline", {}),
            "error_rate": analysis.get("error_rate", 0.0),
            "risk_score": analysis.get("risk_score", 0.0),
            "risk_level": analysis.get("risk_level", "low"),
            "summary": (
                f"Searched {searched_lines_count} lines; "
                f"matches={search_result.get('matched_lines', 0)}, "
                f"risk={analysis.get('risk_level', 'low')} "
                f"({float(analysis.get('risk_score', 0.0)):.1f})"
            ),
            "allowed_roots": allowed_roots,
            "execution_path": "local_bridge",
        }
        return {"status": "completed", "result": result}

    if operation == "health_check":
        return {
            "status": "completed",
            "result": {
                "status": "healthy",
                "components": {"plugin": "ready", "bridge": "healthy"},
                "execution_path": "local_bridge",
                "timestamp": _now_iso(),
            },
        }

    return {
        "status": "failed",
        "error_message": f"Unsupported local operation: {operation}",
        "result": {
            "processed": False,
            "error_code": "UNSUPPORTED_OPERATION",
            "error_reason": f"Unsupported local operation: {operation}",
            "execution_path": "local_bridge",
        },
    }


async def _poll_jobs_forever() -> None:
    while True:
        try:
            if not state.get("remote_enabled", False):
                await asyncio.sleep(POLL_INTERVAL_SECONDS)
                continue
            if not state["server_base_url"] or not state["bridge_access_token"]:
                await asyncio.sleep(POLL_INTERVAL_SECONDS)
                continue

            headers = {"Authorization": f"Bearer {state['bridge_access_token']}"}
            async with httpx.AsyncClient(timeout=10.0) as client:
                next_job = await client.post(
                    f"{state['server_base_url']}/local-agent/jobs/next",
                    headers=headers,
                    json={"bridge_id": "loganalyzer-local-bridge"},
                )
                payload = next_job.json()
                state["last_poll_at"] = _now_iso()

                if payload.get("status") == "rejected":
                    _clear_bridge_session()
                    await asyncio.sleep(POLL_INTERVAL_SECONDS)
                    continue

                if payload.get("status") != "job":
                    await asyncio.sleep(POLL_INTERVAL_SECONDS)
                    continue

                job = payload.get("job", {})
                job_id = str(job.get("job_id", ""))
                if not job_id:
                    await asyncio.sleep(POLL_INTERVAL_SECONDS)
                    continue

                await client.post(
                    f"{state['server_base_url']}/local-agent/jobs/{job_id}/heartbeat",
                    headers=headers,
                    json={"timestamp": _now_iso()},
                )

                outcome = await _process_job(job)
                await client.post(
                    f"{state['server_base_url']}/local-agent/jobs/{job_id}/result",
                    headers=headers,
                    json={
                        "status": outcome.get("status", "completed"),
                        "result": outcome.get("result", {}),
                        "error_message": str(outcome.get("error_message", "")),
                        "timestamp": _now_iso(),
                    },
                )
        except Exception:
            await asyncio.sleep(POLL_INTERVAL_SECONDS)
