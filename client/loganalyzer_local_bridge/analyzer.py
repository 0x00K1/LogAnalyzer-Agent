"""Log analysis engine: severity detection, signature normalisation, pattern matching."""

from __future__ import annotations

import re
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from .patterns import _SECURITY_PATTERN_GROUPS


def _severity_rank(severity: str) -> int:
    order = {"debug": 0, "info": 1, "warning": 2, "error": 3, "critical": 4}
    return order.get(severity.lower().strip(), -1)


def _detect_line_severity(line: str) -> str:
    lowered = line.lower()
    if "critical" in lowered or "fatal" in lowered:
        return "critical"
    if "error" in lowered or "exception" in lowered or "traceback" in lowered:
        return "error"
    if "warning" in lowered or "warn" in lowered:
        return "warning"
    if "info" in lowered:
        return "info"
    if "debug" in lowered:
        return "debug"
    return "unknown"


def _normalize_signature(line: str) -> str:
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


def _match_security_categories(line: str) -> List[str]:
    categories: List[str] = []
    for category, patterns in _SECURITY_PATTERN_GROUPS.items():
        if any(pattern.search(line) for pattern in patterns):
            categories.append(category)
    return categories


def _safe_max_lines(value: Any) -> int:
    try:
        parsed = int(value)
    except Exception:
        parsed = 1000
    return max(1, min(100_000, parsed))


def _allowed_path_check(path_value: str, allowed_roots: List[str]) -> Dict[str, Any]:
    if not path_value.strip():
        return {"ok": False, "code": "PATH_EMPTY", "message": "log_path is required"}

    file_path = Path(path_value).expanduser()
    resolved_file = Path(
        str(file_path.resolve(strict=False))
        if not file_path.exists()
        else str(file_path.resolve())
    )
    # Inline _normalize_path to avoid circular import.
    try:
        resolved_file = Path(str(Path(path_value).expanduser().resolve(strict=False)))
    except Exception:
        resolved_file = Path(str(Path(path_value).expanduser()))

    if not resolved_file.exists():
        return {
            "ok": False,
            "code": "PATH_NOT_FOUND",
            "message": f"log_path does not exist: {resolved_file}",
        }
    if not resolved_file.is_file():
        return {
            "ok": False,
            "code": "PATH_NOT_FILE",
            "message": f"log_path is not a file: {resolved_file}",
        }

    if not allowed_roots:
        return {
            "ok": False,
            "code": "ALLOWLIST_EMPTY",
            "message": "No allowed roots configured for local log access",
        }

    for root in allowed_roots:
        root_path = Path(root)
        try:
            resolved_file.relative_to(root_path)
            return {"ok": True, "path": str(resolved_file)}
        except Exception:
            continue

    return {
        "ok": False,
        "code": "PATH_OUTSIDE_ALLOWED_ROOTS",
        "message": "log_path is outside configured allowed roots",
    }


def _read_log_lines(path_value: str, encoding: str, max_lines: int) -> List[str]:
    lines: List[str] = []
    with Path(path_value).open("r", encoding=encoding, errors="replace") as handle:
        for index, line in enumerate(handle):
            if index >= max_lines:
                break
            stripped = line.rstrip("\n")
            if stripped:
                lines.append(stripped)
    return lines


def _match_pattern(line: str, pattern: str, pattern_mode: str, case_sensitive: bool) -> bool:
    if not pattern:
        return False
    if pattern_mode == "regex":
        flags = 0 if case_sensitive else re.IGNORECASE
        return re.search(pattern, line, flags=flags) is not None
    if case_sensitive:
        return pattern in line
    return pattern.lower() in line.lower()


def _analyze_lines(lines: List[str], severity_threshold: str) -> Dict[str, Any]:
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
    sample_matches: List[str] = []
    signature_counts: Counter[str] = Counter()
    pattern_counts: Counter[str] = Counter()
    suspicious_events: List[Dict[str, Any]] = []
    timeline_points: List[datetime] = []

    for line_number, line in enumerate(lines, start=1):
        severity = _detect_line_severity(line)
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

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
                    "severity": severity,
                    "categories": categories,
                    "text": line[:300],
                }
            )

        timestamp = _parse_line_timestamp(line)
        if timestamp:
            timeline_points.append(timestamp)

        if threshold_rank < 0 or _severity_rank(severity) >= threshold_rank:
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
    analyzed_count = len(lines)
    error_rate = (
        (critical_count + error_count) / analyzed_count
    ) if analyzed_count > 0 else 0.0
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

    return {
        "analyzed_lines": analyzed_count,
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
    }


def _build_failed_result(
    code: str,
    message: str,
    log_path: str,
    allowed_roots: List[str],
) -> Dict[str, Any]:
    return {
        "status": "failed",
        "error_message": message,
        "result": {
            "processed": False,
            "error_code": code,
            "error_reason": message,
            "log_path": log_path,
            "allowed_roots": allowed_roots,
            "execution_path": "local_bridge",
        },
    }
