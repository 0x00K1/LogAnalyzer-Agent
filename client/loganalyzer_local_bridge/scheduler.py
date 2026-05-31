"""Scan schedule CRUD, execution, and background scheduler loop."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from .alerts import _dispatch_alert_from_analysis
from .analyzer import _analyze_lines, _safe_max_lines
from .config import SCHEDULE_MIN_INTERVAL_SECONDS
from .database import _db_path, _record_scan_run
from .state import state
from .utils import _merge_allowed_roots, _now_iso


# ---------------------------------------------------------------------------
# Windows Event Log channel mapping for on-demand search
# ---------------------------------------------------------------------------

# Maps the source names MindAI (and users) may pass → canonical Windows
# Event Log channel names accepted by wevtutil / Get-WinEvent.
_WINDOWS_EVENT_CHANNEL_MAP: Dict[str, str] = {
    "windows-event-security": "Security",
    "security": "Security",
    "windows-event-application": "Application",
    "application": "Application",
    "windows-event-system": "System",
    "system": "System",
    "windows-event-defender": "Microsoft-Windows-Windows Defender/Operational",
    "defender": "Microsoft-Windows-Windows Defender/Operational",
    "windows-event-powershell": "Microsoft-Windows-PowerShell/Operational",
    "powershell": "Microsoft-Windows-PowerShell/Operational",
    "windows-event-sysmon": "Microsoft-Windows-Sysmon/Operational",
    "sysmon": "Microsoft-Windows-Sysmon/Operational",
}


# ---------------------------------------------------------------------------
# Search runner (also used by jobs.py)
# ---------------------------------------------------------------------------

def _run_search_request(
    payload: Dict[str, Any],
    allowed_roots: List[str],
) -> Dict[str, Any]:
    from .analyzer import (  # noqa: PLC0415
        _allowed_path_check,
        _match_pattern,
        _read_log_lines,
    )

    pattern = str(payload.get("pattern") or "").strip()
    # Allow callers to send a ``patterns`` list — match the server-side
    # contract instead of failing with a confusing "pattern is required"
    # when MindAI sends only the multi-keyword form.
    if not pattern:
        patterns_raw = payload.get("patterns")
        if isinstance(patterns_raw, (list, tuple)):
            cleaned = [str(p).strip() for p in patterns_raw if str(p).strip()]
            if cleaned:
                pattern_mode_hint = str(
                    payload.get("pattern_mode") or "text"
                ).strip().lower()
                if pattern_mode_hint == "text":
                    import re as _re  # noqa: PLC0415
                    pattern = "|".join(_re.escape(p) for p in cleaned)
                else:
                    pattern = "|".join(f"(?:{p})" for p in cleaned)
                payload = dict(payload)
                payload["pattern_mode"] = "regex"
    if not pattern:
        raise ValueError("pattern is required")
    pattern_mode = str(payload.get("pattern_mode") or "text").strip().lower()
    if pattern_mode not in {"text", "regex"}:
        raise ValueError("pattern_mode must be text or regex")
    case_sensitive = bool(payload.get("case_sensitive", False))
    severity_threshold = str(payload.get("severity_threshold") or "").strip().lower()
    max_lines = _safe_max_lines(payload.get("max_lines", 1000))
    targets = payload.get("targets") if isinstance(payload.get("targets"), list) else []

    source_lines: List[str] = []
    source_name = "search_targets"
    data_source_type = "content"
    event_log_channel = ""
    event_source_value = ""
    lookback_seconds_used: int = 0
    time_range_start = ""
    time_range_end = ""
    if targets:
        data_source_type = "file"
        for target in targets:
            if not isinstance(target, dict):
                continue
            target_type = str(target.get("type") or "file")
            if target_type != "file":
                continue
            file_path = str(target.get("path") or "").strip()
            if not file_path:
                continue
            checked = _allowed_path_check(file_path, allowed_roots)
            if not checked.get("ok"):
                continue
            try:
                source_lines.extend(
                    _read_log_lines(str(checked.get("path") or file_path), "utf-8", max_lines)
                )
                source_name = str(checked.get("path") or file_path)
            except Exception:
                continue
    else:
        content = str(payload.get("content") or "")
        if content:
            source_lines = [line for line in content.splitlines() if line.strip()]
            source_name = str(payload.get("source") or "manual_input")
            data_source_type = "content"
        else:
            log_path = str(payload.get("log_path") or "").strip()
            if log_path:
                checked = _allowed_path_check(log_path, allowed_roots)
                if not checked.get("ok"):
                    raise ValueError(str(checked.get("message") or "Path access denied"))
                source_lines = _read_log_lines(
                    str(checked.get("path") or log_path), "utf-8", max_lines
                )
                source_name = str(checked.get("path") or log_path)
                data_source_type = "file"
            else:
                # On Windows, a source name that maps to a known event log channel
                # can be queried live via wevtutil / Get-WinEvent so that
                # on-demand searches (e.g. "failed logins in last 24 hours")
                # don't depend on a pre-exported text file.
                import platform  # noqa: PLC0415
                event_source_value = str(
                    payload.get("event_source") or payload.get("source") or ""
                ).strip()
                channel = _WINDOWS_EVENT_CHANNEL_MAP.get(
                    event_source_value.lower(), ""
                )
                if not channel:
                    # Already a canonical channel? Accept that too.
                    for canonical in set(_WINDOWS_EVENT_CHANNEL_MAP.values()):
                        if canonical.lower() == event_source_value.lower():
                            channel = canonical
                            break
                if channel and platform.system() == "Windows":
                    from .collector import _query_windows_event_log  # noqa: PLC0415
                    from datetime import datetime, timedelta, timezone  # noqa: PLC0415
                    lookback_raw = payload.get("lookback_seconds")
                    since_iso = ""
                    if lookback_raw is not None:
                        try:
                            lb = int(lookback_raw)
                            if lb > 0:
                                lb = max(60, min(60 * 60 * 24 * 30, lb))
                                since_dt = datetime.now(tz=timezone.utc) - timedelta(seconds=lb)
                                since_iso = since_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                                lookback_seconds_used = lb
                                time_range_start = since_iso
                                time_range_end = datetime.now(
                                    tz=timezone.utc
                                ).strftime("%Y-%m-%dT%H:%M:%SZ")
                        except Exception:
                            since_iso = ""
                    max_events = payload.get("max_events")
                    try:
                        max_events_int = int(max_events) if max_events else max_lines
                    except Exception:
                        max_events_int = max_lines
                    max_events_int = max(1, min(5000, max_events_int))
                    source_lines = _query_windows_event_log(
                        channel, max_events=max_events_int, since_iso=since_iso
                    )
                    source_name = channel
                    data_source_type = "windows_event_log"
                    event_log_channel = channel
                elif channel:
                    raise ValueError(
                        f"event_source={event_source_value!r} resolves to "
                        f"channel {channel!r} but bridge OS is not Windows"
                    )
                else:
                    raise ValueError("Provide targets, content, or log_path")

    matches: List[Dict[str, Any]] = []
    matched_lines: List[str] = []
    for line_no, line in enumerate(source_lines, start=1):
        if not _match_pattern(line, pattern, pattern_mode, case_sensitive):
            continue
        matched_lines.append(line)
        if len(matches) < 200:
            matches.append({"line": line_no, "text": line[:300], "source": source_name})

    analysis = _analyze_lines(matched_lines, severity_threshold=severity_threshold)
    return {
        "run_id": f"run-{uuid.uuid4().hex[:12]}",
        "status": "completed",
        "source": source_name,
        "pattern": pattern,
        "pattern_mode": pattern_mode,
        "case_sensitive": case_sensitive,
        "searched_lines": len(source_lines),
        "matched_lines": len(matched_lines),
        "matches": matches,
        "analysis": analysis,
        "risk_score": analysis.get("risk_score"),
        "risk_level": analysis.get("risk_level"),
        "data_source_type": data_source_type,
        "event_source": event_source_value,
        "event_log_channel": event_log_channel,
        "lookback_seconds": (
            lookback_seconds_used if lookback_seconds_used else None
        ),
        "events_retrieved": len(source_lines),
        "time_range_start": time_range_start,
        "time_range_end": time_range_end,
        "authoritative": len(source_lines) > 0,
        "timestamp": _now_iso(),
    }


# ---------------------------------------------------------------------------
# Schedule CRUD
# ---------------------------------------------------------------------------

def _schedule_from_row(row: Any) -> Dict[str, Any]:
    targets: List[Dict[str, Any]] = []
    query: Dict[str, Any] = {}
    try:
        targets_raw = json.loads(row[4]) if row[4] else []
        if isinstance(targets_raw, list):
            targets = [item for item in targets_raw if isinstance(item, dict)]
    except Exception:
        targets = []
    try:
        query_raw = json.loads(row[5]) if row[5] else {}
        if isinstance(query_raw, dict):
            query = query_raw
    except Exception:
        query = {}
    return {
        "schedule_id": row[0],
        "name": row[1],
        "enabled": bool(row[2]),
        "interval_seconds": int(row[3]),
        "targets": targets,
        "query": query,
        "severity_threshold": row[6] or "",
        "max_lines": int(row[7]),
        "lookback_seconds": int(row[8]),
        "next_run_at": row[9],
        "last_run_at": row[10],
        "created_at": row[11],
        "updated_at": row[12],
    }


def _list_schedules() -> List[Dict[str, Any]]:
    with sqlite3.connect(_db_path()) as conn:
        rows = conn.execute(
            "SELECT schedule_id, name, enabled, interval_seconds, targets_json, query_json, "
            "severity_threshold, max_lines, lookback_seconds, next_run_at, last_run_at, "
            "created_at, updated_at "
            "FROM scan_schedules ORDER BY created_at DESC"
        ).fetchall()
    return [_schedule_from_row(row) for row in rows]


def _upsert_schedule(record: Dict[str, Any]) -> Dict[str, Any]:
    now = _now_iso()
    schedule_id = str(record.get("schedule_id") or f"sch-{uuid.uuid4().hex[:12]}")
    interval_seconds = max(
        SCHEDULE_MIN_INTERVAL_SECONDS,
        int(record.get("interval_seconds") or SCHEDULE_MIN_INTERVAL_SECONDS),
    )
    targets = record.get("targets") if isinstance(record.get("targets"), list) else []
    query = record.get("query") if isinstance(record.get("query"), dict) else {}
    severity_threshold = str(record.get("severity_threshold") or "").strip().lower()
    max_lines = _safe_max_lines(record.get("max_lines", 1000))
    lookback_seconds = max(60, int(record.get("lookback_seconds") or 3600))
    enabled = bool(record.get("enabled", True))
    next_run_at = str(
        record.get("next_run_at")
        or (datetime.utcnow() + timedelta(seconds=interval_seconds)).isoformat()
    )
    with sqlite3.connect(_db_path()) as conn:
        conn.execute(
            "INSERT INTO scan_schedules "
            "(schedule_id, name, enabled, interval_seconds, targets_json, query_json, "
            "severity_threshold, max_lines, lookback_seconds, next_run_at, last_run_at, "
            "created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(schedule_id) DO UPDATE SET name = excluded.name, "
            "enabled = excluded.enabled, interval_seconds = excluded.interval_seconds, "
            "targets_json = excluded.targets_json, query_json = excluded.query_json, "
            "severity_threshold = excluded.severity_threshold, "
            "max_lines = excluded.max_lines, lookback_seconds = excluded.lookback_seconds, "
            "next_run_at = excluded.next_run_at, updated_at = excluded.updated_at",
            (
                schedule_id,
                str(record.get("name") or "Unnamed Schedule"),
                1 if enabled else 0,
                interval_seconds,
                json.dumps(targets),
                json.dumps(query),
                severity_threshold,
                max_lines,
                lookback_seconds,
                next_run_at,
                str(record.get("last_run_at") or ""),
                str(record.get("created_at") or now),
                now,
            ),
        )
        conn.commit()
    all_schedules = {item["schedule_id"]: item for item in _list_schedules()}
    return all_schedules[schedule_id]


# ---------------------------------------------------------------------------
# Schedule runner
# ---------------------------------------------------------------------------

async def _run_schedule_once(schedule: Dict[str, Any]) -> Dict[str, Any]:
    payload = {
        "pattern": str(schedule.get("query", {}).get("pattern") or ""),
        "pattern_mode": str(schedule.get("query", {}).get("pattern_mode") or "text"),
        "case_sensitive": bool(schedule.get("query", {}).get("case_sensitive", False)),
        "targets": schedule.get("targets", []),
        "severity_threshold": schedule.get("severity_threshold", ""),
        "max_lines": int(schedule.get("max_lines", 1000)),
        "lookback_seconds": int(schedule.get("lookback_seconds", 3600)),
    }
    started_at = _now_iso()
    result = _run_search_request(payload, _merge_allowed_roots())
    analysis = (
        result.get("analysis", {})
        if isinstance(result.get("analysis"), dict)
        else {}
    )
    await _dispatch_alert_from_analysis(
        analysis,
        {
            "source": schedule.get("name"),
            "source_type": "scheduled_scan",
            "schedule_id": schedule.get("schedule_id"),
        },
    )
    _record_scan_run(
        str(result.get("run_id") or f"run-{uuid.uuid4().hex[:12]}"),
        str(schedule.get("schedule_id") or ""),
        "completed",
        result,
        started_at,
    )
    with sqlite3.connect(_db_path()) as conn:
        next_run_at = datetime.utcnow() + timedelta(
            seconds=int(schedule.get("interval_seconds", SCHEDULE_MIN_INTERVAL_SECONDS))
        )
        conn.execute(
            "UPDATE scan_schedules SET last_run_at = ?, next_run_at = ?, updated_at = ? "
            "WHERE schedule_id = ?",
            (_now_iso(), next_run_at.isoformat(), _now_iso(), schedule.get("schedule_id")),
        )
        conn.commit()
    return result


# ---------------------------------------------------------------------------
# Background loop
# ---------------------------------------------------------------------------

async def _schedule_forever() -> None:
    import asyncio  # noqa: PLC0415

    while True:
        try:
            now = datetime.utcnow()
            for schedule in _list_schedules():
                if not schedule.get("enabled", True):
                    continue
                try:
                    next_run = datetime.fromisoformat(str(schedule.get("next_run_at") or ""))
                except Exception:
                    next_run = now
                if now < next_run:
                    continue
                await _run_schedule_once(schedule)
            state["last_schedule_tick_at"] = _now_iso()
        except Exception:
            pass
        await asyncio.sleep(1)
