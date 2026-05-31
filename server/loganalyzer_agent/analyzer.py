"""Log analysis engine: severity analysis, pattern matching, and content parsing.

Public API
----------
_analyze_log_content   – full severity + security pattern analysis of log content
_search_pattern_content – pre-filter by pattern, then run full analysis
_read_text_with_limits – safe file reader with line cap
_normalize_max_lines   – clamp max_lines to safe bounds
"""

from __future__ import annotations

import os
import re
from collections import Counter as CollectionCounter
from datetime import datetime
from typing import Any, Dict, Optional

from . import state as _state
from .database import _insert_log_entry, _log_count
from .patterns import _detect_line_severity, _match_security_categories, _severity_rank
from .utils import _coerce_bool, _coerce_int, _coerce_string, _now_iso


# ---------------------------------------------------------------------------
# Low-level text helpers
# ---------------------------------------------------------------------------


def _normalize_signature(line: str) -> str:
    """Produce a normalized, de-identified signature from a log line for counting."""
    normalized = line.lower()
    normalized = re.sub(
        r"\b\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:z)?\b",
        "<timestamp>",
        normalized,
    )
    normalized = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<ip>", normalized)
    normalized = re.sub(
        r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b",
        "<uuid>",
        normalized,
    )
    normalized = re.sub(r"\b0x[0-9a-f]+\b", "<hex>", normalized)
    normalized = re.sub(r"\b\d+\b", "<num>", normalized)
    normalized = re.sub(r"\s+", " ", normalized).strip()
    return normalized[:200]


def _parse_line_timestamp(line: str) -> Optional[datetime]:
    """Extract the first parseable timestamp from a log line, or return None."""
    iso_match = re.search(
        r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z)?\b",
        line,
    )
    if iso_match:
        token = iso_match.group(0).replace("Z", "")
        for fmt in (
            "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S",
        ):
            try:
                return datetime.strptime(token, fmt)
            except ValueError:
                continue

    syslog_match = re.search(r"\b[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b", line)
    if syslog_match:
        token = f"{datetime.utcnow().year} {syslog_match.group(0)}"
        try:
            return datetime.strptime(token, "%Y %b %d %H:%M:%S")
        except ValueError:
            return None
    return None


def _read_text_with_limits(path: str, encoding: str, max_lines: int) -> str:
    """Read a text file up to *max_lines* lines."""
    lines: list[str] = []
    with open(path, "r", encoding=encoding, errors="replace") as handle:
        for idx, line in enumerate(handle):
            if idx >= max_lines:
                break
            lines.append(line.rstrip("\n"))
    return "\n".join(lines)


def _normalize_max_lines(value: Any, default_value: int = 1000) -> int:
    """Clamp a user-supplied max_lines value to a safe range [1, 100 000]."""
    candidate = _coerce_int(value)
    if candidate is None:
        return default_value
    return max(1, min(100_000, candidate))


# ---------------------------------------------------------------------------
# Core analysis
# ---------------------------------------------------------------------------


def _analyze_log_content(
    source: str,
    content: str,
    severity_threshold: str,
    log_path: str,
    *,
    data_source_type: str = "content",
    event_log_channel: str = "",
    lookback_seconds: Optional[int] = None,
    events_retrieved: Optional[int] = None,
    time_range_start: str = "",
    time_range_end: str = "",
    authoritative: bool = True,
) -> Dict[str, Any]:
    """Analyze raw log *content* and return a structured result dict.

    Extra keyword args populate the evidence block so the orchestrator can
    structurally verify *which* source was actually read (event log channel,
    file path, inline content) and how much of the requested window was
    covered. ``authoritative=False`` means the agent fell back to a weaker
    source (e.g. content with no real records) and the result must not be
    trusted as a final answer.
    """
    lines = [line for line in content.splitlines() if line.strip()]
    analyzed_lines = len(lines)
    threshold_rank = _severity_rank(severity_threshold) if severity_threshold else -1

    severity_counts: Dict[str, int] = {
        "critical": 0,
        "error": 0,
        "warning": 0,
        "info": 0,
        "debug": 0,
        "unknown": 0,
    }
    matched_lines = 0
    sample_matches: list[str] = []
    signature_counts: CollectionCounter[str] = CollectionCounter()
    pattern_counts: CollectionCounter[str] = CollectionCounter()
    suspicious_events: list[Dict[str, Any]] = []
    timeline_points: list[datetime] = []

    for line_number, line in enumerate(lines, start=1):
        sev = _detect_line_severity(line)
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

        signature = _normalize_signature(line)
        if signature:
            signature_counts[signature] += 1

        categories = _match_security_categories(line)
        for category in categories:
            pattern_counts[category] += 1
        if categories and len(suspicious_events) < 25:
            suspicious_events.append(
                {
                    "line": line_number,
                    "severity": sev,
                    "categories": categories,
                    "text": line[:300],
                }
            )

        timestamp = _parse_line_timestamp(line)
        if timestamp:
            timeline_points.append(timestamp)

        if threshold_rank < 0 or _severity_rank(sev) >= threshold_rank:
            matched_lines += 1
            if len(sample_matches) < 5:
                sample_matches.append(line[:300])

    top_signatures = [
        {"signature": sig, "count": count}
        for sig, count in signature_counts.most_common(10)
    ]
    timeline: Dict[str, Any] = {}
    if timeline_points:
        earliest = min(timeline_points)
        latest = max(timeline_points)
        timeline = {
            "start": earliest.isoformat(),
            "end": latest.isoformat(),
            "duration_seconds": max(0.0, (latest - earliest).total_seconds()),
        }

    critical_count = int(severity_counts.get("critical", 0))
    error_count = int(severity_counts.get("error", 0))
    warning_count = int(severity_counts.get("warning", 0))
    security_hit_count = int(sum(pattern_counts.values()))
    error_rate = (
        (critical_count + error_count) / analyzed_lines
    ) if analyzed_lines > 0 else 0.0
    risk_score = min(
        100.0,
        (critical_count * 12.0)
        + (error_count * 5.0)
        + (warning_count * 1.5)
        + (security_hit_count * 6.0)
        + (error_rate * 35.0),
    )
    if risk_score >= 70:
        risk_level = "high"
    elif risk_score >= 35:
        risk_level = "medium"
    else:
        risk_level = "low"

    summary = (
        f"Analyzed {analyzed_lines} lines from {source}; "
        f"matched {matched_lines}, risk={risk_level} ({risk_score:.1f})"
    )

    result_payload = {
        "source": source,
        "severity_threshold": severity_threshold,
        "log_path": log_path,
        "analyzed_lines": analyzed_lines,
        "matched_lines": matched_lines,
        "severity_counts": severity_counts,
        "sample_matches": sample_matches,
        "pattern_counts": dict(pattern_counts),
        "suspicious_events": suspicious_events,
        "top_signatures": top_signatures,
        "timeline": timeline,
        "error_rate": round(error_rate, 4),
        "risk_score": round(risk_score, 2),
        "risk_level": risk_level,
        "summary": summary,
    }
    _insert_log_entry(
        source=source,
        content=content[:4000] if content else summary,
        severity_threshold=severity_threshold,
        analyzed_lines=analyzed_lines,
        matched_lines=matched_lines,
        log_path=log_path,
        raw_result=result_payload,
    )
    _state.task_metrics["log_records_processed"] += analyzed_lines

    # Evidence block: a small, normalized "proof of work" payload the
    # orchestrator's response validator can structurally cross-check against
    # the operation's output_summary_schema.evidence_keys. Keeping it
    # additive avoids breaking older callers that only read top-level fields.
    evidence = {
        "operation": "analyze_logs",
        "source": source,
        "log_path": log_path,
        "analyzed_lines": analyzed_lines,
        "matched_lines": matched_lines,
        "severity_counts": severity_counts,
        "suspicious_events_count": len(suspicious_events),
        "top_signature_count": len(top_signatures),
        "risk_score": round(risk_score, 2),
        "risk_level": risk_level,
        "had_input": analyzed_lines > 0,
        "data_source_type": data_source_type,
        "event_log_channel": event_log_channel,
        "lookback_seconds": lookback_seconds,
        "events_retrieved": (
            int(events_retrieved) if events_retrieved is not None else analyzed_lines
        ),
        "time_range_start": time_range_start,
        "time_range_end": time_range_end,
        "authoritative": bool(authoritative and analyzed_lines > 0),
    }

    return {
        "processed": True,
        "source": source,
        "severity_threshold": severity_threshold,
        "log_path": log_path,
        "analyzed_lines": analyzed_lines,
        "matched_lines": matched_lines,
        "severity_counts": severity_counts,
        "summary": summary,
        "sample_matches": sample_matches,
        "pattern_counts": dict(pattern_counts),
        "suspicious_events": suspicious_events,
        "top_signatures": top_signatures,
        "timeline": timeline,
        "error_rate": round(error_rate, 4),
        "risk_score": round(risk_score, 2),
        "risk_level": risk_level,
        "log_count": _log_count(),
        "evidence": evidence,
        "execution_path": "remote",
    }


# ---------------------------------------------------------------------------
# Pattern search
# ---------------------------------------------------------------------------


def _pattern_match_line(
    line: str, pattern: str, pattern_mode: str, case_sensitive: bool
) -> bool:
    if not pattern:
        return False
    if pattern_mode == "regex":
        flags = 0 if case_sensitive else re.IGNORECASE
        return re.search(pattern, line, flags=flags) is not None
    if case_sensitive:
        return pattern in line
    return pattern.lower() in line.lower()


def _search_pattern_content(
    source: str,
    content: str,
    pattern: str,
    pattern_mode: str,
    case_sensitive: bool,
    severity_threshold: str,
    log_path: str,
    *,
    data_source_type: str = "content",
    event_log_channel: str = "",
    lookback_seconds: Optional[int] = None,
    events_retrieved: Optional[int] = None,
    time_range_start: str = "",
    time_range_end: str = "",
    authoritative: bool = True,
) -> Dict[str, Any]:
    """Filter *content* by *pattern*, then run full analysis on matching lines."""
    lines = [line for line in content.splitlines() if line.strip()]
    matched: list[Dict[str, Any]] = []
    matched_lines: list[str] = []

    for line_no, line in enumerate(lines, start=1):
        if not _pattern_match_line(line, pattern, pattern_mode, case_sensitive):
            continue
        matched_lines.append(line)
        if len(matched) < 200:
            matched.append({"line": line_no, "text": line[:300]})

    analyzed_content = "\n".join(matched_lines)
    analysis = _analyze_log_content(
        source=source,
        content=analyzed_content,
        severity_threshold=severity_threshold,
        log_path=log_path,
        data_source_type=data_source_type,
        event_log_channel=event_log_channel,
        lookback_seconds=lookback_seconds,
        events_retrieved=events_retrieved if events_retrieved is not None else len(lines),
        time_range_start=time_range_start,
        time_range_end=time_range_end,
        authoritative=authoritative,
    )
    analysis["pattern"] = pattern
    analysis["pattern_mode"] = pattern_mode
    analysis["case_sensitive"] = case_sensitive
    analysis["searched_lines"] = len(lines)
    analysis["matched_lines"] = len(matched_lines)
    analysis["matches"] = matched
    analysis["summary"] = (
        f"Searched {len(lines)} lines from {source}; pattern matches={len(matched_lines)}, "
        f"risk={analysis.get('risk_level', 'low')} ({float(analysis.get('risk_score', 0.0)):.1f})"
    )
    # Update the evidence block to reflect the pattern-search shape so the
    # orchestrator can detect zero-matches-with-real-work vs no-input fake-success.
    evidence = analysis.get("evidence")
    if isinstance(evidence, dict):
        evidence.update(
            {
                "operation": "search_patterns",
                "pattern": pattern,
                "pattern_mode": pattern_mode,
                "case_sensitive": case_sensitive,
                "searched_lines": len(lines),
                "matched_lines": len(matched_lines),
                "had_input": len(lines) > 0,
                "data_source_type": data_source_type,
                "event_log_channel": event_log_channel,
                "lookback_seconds": lookback_seconds,
                "events_retrieved": (
                    int(events_retrieved)
                    if events_retrieved is not None
                    else len(lines)
                ),
                "time_range_start": time_range_start,
                "time_range_end": time_range_end,
                "authoritative": bool(authoritative and len(lines) > 0),
            }
        )
    return analysis
