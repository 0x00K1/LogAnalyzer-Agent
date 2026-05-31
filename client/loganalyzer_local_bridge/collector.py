"""Log collector infrastructure: sources, offsets, OS-native readers, watchdog."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List

from .alerts import _dispatch_alert_from_analysis
from .analyzer import _allowed_path_check, _analyze_lines
from .config import POLL_INTERVAL_SECONDS
from .database import _db_path, _offset_get, _offset_set
from .state import _watchdog_dirty_sources, state
from .utils import _current_os, _merge_allowed_roots, _normalize_path, _now_iso, _parse_allowed_roots

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
except Exception:
    FileSystemEventHandler = None  # type: ignore[assignment,misc]
    Observer = None  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Watchdog file-change handler
# ---------------------------------------------------------------------------

_watchdog_path_to_sources: Dict[str, List[str]] = {}

if FileSystemEventHandler is not None:
    class _LogFileChangeHandler(FileSystemEventHandler):  # type: ignore[misc]
        def on_modified(self, event: Any) -> None:
            if getattr(event, "is_directory", False):
                return
            changed = _normalize_path(getattr(event, "src_path", ""))
            for source_id in _watchdog_path_to_sources.get(changed, []):
                _watchdog_dirty_sources[source_id] = time.time()

        def on_created(self, event: Any) -> None:
            self.on_modified(event)
else:
    class _LogFileChangeHandler:  # type: ignore[no-redef]
        pass


def _start_watchdog_for_file_sources(sources: List[Dict[str, Any]]) -> None:
    from .state import _watchdog_observer  # resolve current ref

    # Need to write back to the module-level reference in state.py / main.py
    _m = sys.modules.get("loganalyzer_local_bridge.main")

    if Observer is None or FileSystemEventHandler is None:
        state["watch_mode"] = "polling"
        return
    current_observer = getattr(_m, "_watchdog_observer", None) if _m else None
    if current_observer is not None:
        return

    path_map: Dict[str, List[str]] = {}
    observer = Observer()
    handler = _LogFileChangeHandler()
    for source in sources:
        if str(source.get("source_type") or "") != "file":
            continue
        config = source.get("config", {}) if isinstance(source.get("config"), dict) else {}
        raw_path = str(config.get("path") or "").strip()
        if not raw_path:
            continue
        path = _normalize_path(raw_path)
        parent = str(Path(path).parent)
        if not Path(parent).exists():
            continue
        path_map.setdefault(path, []).append(str(source.get("source_id")))
        try:
            observer.schedule(handler, parent, recursive=False)
        except Exception:
            continue
    if not path_map:
        state["watch_mode"] = "polling"
        return
    _watchdog_path_to_sources.clear()
    _watchdog_path_to_sources.update(path_map)
    observer.start()
    if _m is not None:
        _m._watchdog_observer = observer  # type: ignore[attr-defined]
    state["watch_mode"] = "watchdog"


def _stop_watchdog() -> None:
    _m = sys.modules.get("loganalyzer_local_bridge.main")
    current_observer = getattr(_m, "_watchdog_observer", None) if _m else None
    if current_observer is None:
        return
    try:
        current_observer.stop()
        current_observer.join(timeout=2.0)
    except Exception:
        pass
    if _m is not None:
        _m._watchdog_observer = None  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# Default collector sources
# ---------------------------------------------------------------------------

def _default_collector_sources() -> List[Dict[str, Any]]:
    current = _current_os()
    sources: List[Dict[str, Any]] = []
    if current == "windows":
        for channel in ("Application", "System", "Security"):
            sources.append(
                {
                    "source_id": f"windows-event-{channel.lower()}",
                    "source_type": "windows_event_log",
                    "enabled": True,
                    "config": {"channel": channel, "max_events": 200},
                }
            )
        exported_security_log = str(Path.home() / "logs" / "security.log")
        sources.append(
            {
                "source_id": "windows-file-security-export",
                "source_type": "file",
                "enabled": True,
                "config": {
                    "path": exported_security_log,
                    "encoding": "utf-8",
                    "full_scan_on_change": True,
                },
            }
        )
        for channel, sid in [
            ("Microsoft-Windows-Windows Defender/Operational", "windows-event-defender"),
            ("Microsoft-Windows-PowerShell/Operational", "windows-event-powershell"),
            ("Microsoft-Windows-Sysmon/Operational", "windows-event-sysmon"),
        ]:
            sources.append(
                {
                    "source_id": sid,
                    "source_type": "windows_event_log",
                    "enabled": True,
                    "config": {"channel": channel, "max_events": 100},
                }
            )
        win_log_paths = [
            (
                os.path.expandvars(r"%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log"),
                "windows-firewall-log",
            ),
            (
                os.path.expandvars(
                    r"%ProgramData%\Microsoft\Windows Defender\Support\MPLog.log"
                ),
                "windows-defender-mplog",
            ),
        ]
        for file_path, sid in win_log_paths:
            sources.append(
                {
                    "source_id": sid,
                    "source_type": "file",
                    "enabled": True,
                    "config": {"path": file_path, "encoding": "utf-8"},
                }
            )
    elif current == "linux":
        sources.append(
            {
                "source_id": "linux-journald",
                "source_type": "journald",
                "enabled": True,
                "config": {"unit": "", "max_lines": 500},
            }
        )
        for path in (
            "/var/log/syslog",
            "/var/log/auth.log",
            "/var/log/kern.log",
            "/var/log/messages",
        ):
            sources.append(
                {
                    "source_id": f"linux-file-{hashlib.sha1(path.encode('utf-8')).hexdigest()[:10]}",
                    "source_type": "file",
                    "enabled": True,
                    "config": {"path": path, "encoding": "utf-8"},
                }
            )
        for path in ("/var/log/secure", "/var/log/faillog", "/var/log/audit/audit.log"):
            sources.append(
                {
                    "source_id": f"linux-file-{hashlib.sha1(path.encode('utf-8')).hexdigest()[:10]}",
                    "source_type": "file",
                    "enabled": False,
                    "config": {"path": path, "encoding": "utf-8"},
                }
            )
    elif current == "macos":
        sources.append(
            {
                "source_id": "macos-unified-log",
                "source_type": "macos_unified_log",
                "enabled": True,
                "config": {"style": "syslog", "max_lines": 500},
            }
        )
        for path in ("/var/log/system.log", "/var/log/install.log"):
            sources.append(
                {
                    "source_id": f"macos-file-{hashlib.sha1(path.encode('utf-8')).hexdigest()[:10]}",
                    "source_type": "file",
                    "enabled": True,
                    "config": {"path": path, "encoding": "utf-8"},
                }
            )
    extra_files = _parse_allowed_roots(os.getenv("LOGANALYZER_LOCAL_EXTRA_LOG_FILES", ""))
    for file_path in extra_files:
        sources.append(
            {
                "source_id": f"file-extra-{hashlib.sha1(file_path.encode('utf-8')).hexdigest()[:10]}",
                "source_type": "file",
                "enabled": True,
                "config": {"path": file_path, "encoding": "utf-8"},
            }
        )
    return sources


def _seed_collector_sources() -> None:
    with sqlite3.connect(_db_path()) as conn:
        for source in _default_collector_sources():
            conn.execute(
                "INSERT OR IGNORE INTO collector_sources "
                "(source_id, source_type, config_json, enabled, updated_at) VALUES (?, ?, ?, ?, ?)",
                (
                    source["source_id"],
                    source["source_type"],
                    json.dumps(source.get("config", {})),
                    1 if bool(source.get("enabled", True)) else 0,
                    _now_iso(),
                ),
            )

        # Backfill legacy DB rows created before full_scan_on_change existed.
        row = conn.execute(
            "SELECT config_json FROM collector_sources WHERE source_id = ?",
            ("windows-file-security-export",),
        ).fetchone()
        if row:
            try:
                cfg = json.loads(row[0]) if row[0] else {}
            except Exception:
                cfg = {}
            if not isinstance(cfg, dict):
                cfg = {}
            if not bool(cfg.get("full_scan_on_change", False)):
                cfg["full_scan_on_change"] = True
                conn.execute(
                    "UPDATE collector_sources SET config_json = ?, updated_at = ? WHERE source_id = ?",
                    (json.dumps(cfg), _now_iso(), "windows-file-security-export"),
                )
        conn.commit()


def _load_collector_sources(enabled_only: bool = True) -> List[Dict[str, Any]]:
    where = "WHERE enabled = 1" if enabled_only else ""
    with sqlite3.connect(_db_path()) as conn:
        rows = conn.execute(
            f"SELECT source_id, source_type, config_json, enabled "
            f"FROM collector_sources {where} ORDER BY source_id"
        ).fetchall()
    sources: List[Dict[str, Any]] = []
    for row in rows:
        try:
            config = json.loads(row[2]) if row[2] else {}
        except Exception:
            config = {}
        sources.append(
            {
                "source_id": row[0],
                "source_type": row[1],
                "config": config if isinstance(config, dict) else {},
                "enabled": bool(row[3]),
            }
        )
    return sources


def _collector_runtime_status() -> Dict[str, Any]:
    sources = _load_collector_sources(enabled_only=False)
    collection_enabled = bool(state.get("collection_enabled", False))
    watch_mode = str(state.get("watch_mode") or "polling")
    detailed: List[Dict[str, Any]] = []
    enabled_count = 0
    active_count = 0

    for source in sources:
        source_id = str(source.get("source_id") or "")
        source_type = str(source.get("source_type") or "")
        enabled = bool(source.get("enabled", False))
        if enabled:
            enabled_count += 1

        status = "disabled"
        reason = "source_disabled"
        ready = False
        config = source.get("config", {}) if isinstance(source.get("config"), dict) else {}

        if enabled:
            if source_type == "file":
                file_path = str(config.get("path") or "").strip()
                if not file_path:
                    status = "blocked"
                    reason = "missing_path"
                else:
                    checked = _allowed_path_check(file_path, _merge_allowed_roots())
                    if not checked.get("ok"):
                        status = "blocked"
                        reason = str(checked.get("code", "path_denied")).lower()
                    else:
                        resolved = str(checked.get("path") or file_path)
                        if Path(resolved).exists():
                            status = "ready"
                            reason = "watching"
                            ready = True
                        else:
                            status = "blocked"
                            reason = "path_not_found"
            else:
                status = "ready"
                reason = "collector_enabled"
                ready = True

        active = bool(collection_enabled and enabled and ready)
        if active:
            active_count += 1

        detailed.append(
            {
                "source_id": source_id,
                "source_type": source_type,
                "enabled": enabled,
                "active": active,
                "status": status,
                "reason": reason,
            }
        )

    return {
        "watch_mode": watch_mode,
        "collection_enabled": collection_enabled,
        "total_sources": len(sources),
        "enabled_sources": enabled_count,
        "active_sources": active_count,
        "sources": detailed,
    }


# ---------------------------------------------------------------------------
# File collector
# ---------------------------------------------------------------------------

def _collect_file_lines(source: Dict[str, Any]) -> List[str]:
    config = source.get("config", {}) if isinstance(source.get("config"), dict) else {}
    file_path = str(config.get("path") or "").strip()
    if not file_path:
        return []
    path_check = _allowed_path_check(file_path, _merge_allowed_roots())
    if not path_check.get("ok"):
        return []
    resolved_path = str(path_check.get("path") or file_path)
    encoding = str(config.get("encoding") or "utf-8")
    full_scan_on_change = bool(config.get("full_scan_on_change", False))
    cursor = _offset_get(source["source_id"])
    try:
        start_offset = int(cursor) if cursor else 0
    except Exception:
        start_offset = 0
    if full_scan_on_change:
        start_offset = 0
    read_lines: List[str] = []
    with Path(resolved_path).open("r", encoding=encoding, errors="replace") as handle:
        try:
            if start_offset > 0:
                handle.seek(start_offset)
        except Exception:
            start_offset = 0
            handle.seek(0)
        for line in handle:
            stripped = line.rstrip("\n")
            if stripped:
                read_lines.append(stripped)
        try:
            _offset_set(source["source_id"], str(handle.tell()))
        except Exception:
            pass
    return read_lines


# ---------------------------------------------------------------------------
# OS-native log readers
# ---------------------------------------------------------------------------

def _read_windows_event_log(channel: str, max_events: int = 200) -> List[str]:
    """Read *new* events from a Windows Event Log channel using wevtutil.

    Uses ``state['last_collection_at']`` as a lower-bound timestamp so that
    every collector cycle only processes events that arrived since the previous
    run — identical to the journald ``--since`` filter.
    """
    import subprocess  # noqa: PLC0415

    lines: List[str] = []

    # Build an optional XPath time filter so we only fetch events newer than
    # the last collection.  wevtutil's /q: filter needs UTC ISO-8601 with 'Z'.
    since_raw = state.get("last_collection_at")
    xpath_filter = ""
    if since_raw:
        try:
            since_clean = str(since_raw).strip().replace(" ", "T")
            if not since_clean.endswith("Z"):
                since_clean += "Z"
            xpath_filter = f"*[System[TimeCreated[@SystemTime>='{since_clean}']]]"
        except Exception:
            xpath_filter = ""

    wevtutil_cmd = ["wevtutil", "qe", channel, "/c:" + str(max_events), "/rd:true", "/f:text"]
    if xpath_filter:
        wevtutil_cmd += ["/q:" + xpath_filter]

    def _parse_wevtutil_output(stdout: str) -> List[str]:
        parsed: List[str] = []
        current_event_lines: List[str] = []
        for raw_line in stdout.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                if current_event_lines:
                    parsed.append(" | ".join(current_event_lines))
                    current_event_lines = []
                continue
            current_event_lines.append(stripped)
        if current_event_lines:
            parsed.append(" | ".join(current_event_lines))
        return parsed

    try:
        result = subprocess.run(
            wevtutil_cmd,
            capture_output=True,
            text=True,
            timeout=30,
            encoding="utf-8",
            errors="replace",
        )
        if result.returncode == 0 and result.stdout.strip():
            lines = _parse_wevtutil_output(result.stdout)
    except FileNotFoundError:
        try:
            since_clause = ""
            if since_raw:
                try:
                    since_clause = (
                        f" | Where-Object {{ $_.TimeCreated -gt "
                        f"[datetime]::Parse('{since_raw}') }}"
                    )
                except Exception:
                    since_clause = ""
            ps_cmd = (
                f"Get-WinEvent -LogName '{channel}' -MaxEvents {max_events}"
                f"{since_clause}"
                " | ForEach-Object { "
                '"$($_.TimeCreated.ToString(\'yyyy-MM-ddTHH:mm:ss\')) '
                "$($_.LevelDisplayName) [$($_.Id)] $($_.Message -replace '\\r?\\n',' ')\" }"
            )
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=30,
                encoding="utf-8",
                errors="replace",
            )
            if result.returncode == 0 and result.stdout.strip():
                for raw_line in result.stdout.splitlines():
                    stripped = raw_line.strip()
                    if stripped:
                        lines.append(stripped)
        except Exception:
            pass
    except Exception:
        pass
    return lines


def _query_windows_event_log(
    channel: str,
    max_events: int = 500,
    since_iso: str = "",
) -> List[str]:
    """Query a Windows Event Log channel with an explicit time lower-bound.

    Unlike :func:`_read_windows_event_log` (which uses the global
    ``state['last_collection_at']`` cursor), this function accepts an
    explicit *since_iso* timestamp so on-demand searches can specify their
    own look-back window without disturbing the collector's incremental state.
    Events are returned as single-line strings (multi-line wevtutil records
    are joined with ' | ' separators), matching the format produced by the
    background collector.
    """
    import subprocess  # noqa: PLC0415

    lines: List[str] = []
    xpath_filter = ""
    if since_iso:
        try:
            since_clean = str(since_iso).strip().replace(" ", "T")
            if not since_clean.endswith("Z"):
                since_clean += "Z"
            xpath_filter = f"*[System[TimeCreated[@SystemTime>='{since_clean}']]]"
        except Exception:
            xpath_filter = ""

    wevtutil_cmd = ["wevtutil", "qe", channel, "/c:" + str(max_events), "/rd:true", "/f:text"]
    if xpath_filter:
        wevtutil_cmd += ["/q:" + xpath_filter]

    def _parse_wevtutil_output(stdout: str) -> List[str]:
        parsed: List[str] = []
        current_event_lines: List[str] = []
        for raw_line in stdout.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                if current_event_lines:
                    parsed.append(" | ".join(current_event_lines))
                    current_event_lines = []
                continue
            current_event_lines.append(stripped)
        if current_event_lines:
            parsed.append(" | ".join(current_event_lines))
        return parsed

    try:
        result = subprocess.run(
            wevtutil_cmd,
            capture_output=True,
            text=True,
            timeout=30,
            encoding="utf-8",
            errors="replace",
        )
        if result.returncode == 0 and result.stdout.strip():
            lines = _parse_wevtutil_output(result.stdout)
    except FileNotFoundError:
        try:
            since_clause = ""
            if since_iso:
                try:
                    since_clause = (
                        f" | Where-Object {{ $_.TimeCreated -gt "
                        f"[datetime]::Parse('{since_iso}') }}"
                    )
                except Exception:
                    since_clause = ""
            ps_cmd = (
                f"Get-WinEvent -LogName '{channel}' -MaxEvents {max_events}"
                f"{since_clause}"
                " | ForEach-Object { "
                '"$($_.TimeCreated.ToString(\'yyyy-MM-ddTHH:mm:ss\')) '
                "$($_.LevelDisplayName) [$($_.Id)] $($_.Message -replace '\\r?\\n',' ')\" }"
            )
            result = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=30,
                encoding="utf-8",
                errors="replace",
            )
            if result.returncode == 0 and result.stdout.strip():
                for raw_line in result.stdout.splitlines():
                    stripped = raw_line.strip()
                    if stripped:
                        lines.append(stripped)
        except Exception:
            pass
    except Exception:
        pass
    return lines


def _read_journald_lines(unit: str = "", max_lines: int = 500) -> List[str]:
    """Read recent entries from systemd journal using journalctl."""
    import subprocess  # noqa: PLC0415

    lines: List[str] = []
    try:
        cmd = [
            "journalctl",
            "--no-pager",
            "-n", str(max_lines),
            "--output=short-iso",
        ]
        if unit:
            cmd.extend(["-u", unit])
        since = state.get("last_collection_at")
        if since:
            cmd.extend(["--since", since])
        else:
            cmd.extend(["--since", "1 hour ago"])

        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30,
            encoding="utf-8",
            errors="replace",
        )
        if result.returncode == 0 and result.stdout.strip():
            for raw_line in result.stdout.splitlines():
                stripped = raw_line.strip()
                if stripped and not stripped.startswith("-- "):
                    lines.append(stripped)
    except FileNotFoundError:
        pass
    except Exception:
        pass
    return lines


def _read_macos_unified_log(style: str = "syslog", max_lines: int = 500) -> List[str]:
    """Read recent entries from macOS unified logging system."""
    import subprocess  # noqa: PLC0415

    lines: List[str] = []
    try:
        since = state.get("last_collection_at")
        if since:
            since_formatted = since.replace("T", " ")[:19]
        else:
            since_formatted = (
                datetime.utcnow() - timedelta(hours=1)
            ).strftime("%Y-%m-%d %H:%M:%S")

        cmd = [
            "log", "show",
            "--style", style,
            "--start", since_formatted,
            "--info",
            "--predicate",
            "eventType == logEvent AND (messageType == error OR messageType == fault)",
        ]
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30,
            encoding="utf-8",
            errors="replace",
        )
        if result.returncode == 0 and result.stdout.strip():
            count = 0
            for raw_line in result.stdout.splitlines():
                stripped = raw_line.strip()
                if stripped and not stripped.startswith("Filtering"):
                    lines.append(stripped)
                    count += 1
                    if count >= max_lines:
                        break
    except FileNotFoundError:
        pass
    except Exception:
        pass
    return lines


def _collect_system_source_lines(source: Dict[str, Any]) -> List[str]:
    source_type = str(source.get("source_type") or "")
    config = source.get("config", {}) if isinstance(source.get("config"), dict) else {}
    if source_type == "windows_event_log" and _current_os() == "windows":
        channel = str(config.get("channel") or "System")
        max_events = int(config.get("max_events", 200))
        return _read_windows_event_log(channel, max_events=max_events)
    if source_type == "journald" and _current_os() == "linux":
        unit = str(config.get("unit") or "")
        max_lines = int(config.get("max_lines", 500))
        return _read_journald_lines(unit=unit, max_lines=max_lines)
    if source_type == "macos_unified_log" and _current_os() == "macos":
        style = str(config.get("style") or "syslog")
        max_lines = int(config.get("max_lines", 500))
        return _read_macos_unified_log(style=style, max_lines=max_lines)
    return []


# ---------------------------------------------------------------------------
# Collector cycle
# ---------------------------------------------------------------------------

async def _run_collector_cycle() -> None:
    if not state.get("collection_enabled"):
        return
    sources = _load_collector_sources(enabled_only=True)

    _m = sys.modules.get("loganalyzer_local_bridge.main")
    current_observer = getattr(_m, "_watchdog_observer", None) if _m else None
    if current_observer is None:
        _start_watchdog_for_file_sources(sources)

    for source in sources:
        source_type = str(source.get("source_type") or "")
        source_id = str(source.get("source_id") or "unknown")
        config = source.get("config", {}) if isinstance(source.get("config"), dict) else {}
        lines: List[str] = []
        if source_type == "file":
            if state.get("watch_mode") == "watchdog":
                cursor = _offset_get(str(source.get("source_id")))
                if cursor and str(source.get("source_id")) not in _watchdog_dirty_sources:
                    continue
                _watchdog_dirty_sources.pop(str(source.get("source_id")), None)
            lines = _collect_file_lines(source)
        else:
            lines = _collect_system_source_lines(source)
        if not lines:
            continue
        analysis = _analyze_lines(lines, severity_threshold="")
        if source_type == "file":
            subject = str(config.get("path") or source_id)
        elif source_type == "windows_event_log":
            subject = f"EventLog:{config.get('channel', 'System')}"
        elif source_type == "journald":
            unit = str(config.get("unit") or "all")
            subject = f"journald:{unit}"
        elif source_type == "macos_unified_log":
            subject = "macos:unified_log"
        else:
            subject = source_id
        context = {
            "source": source_id,
            "subject": subject,
            "source_type": source_type,
            "config": config,
        }
        await _dispatch_alert_from_analysis(analysis, context)
    state["last_collection_at"] = _now_iso()


async def _collector_forever() -> None:
    while True:
        try:
            await _run_collector_cycle()
        except Exception:
            pass
        import asyncio  # noqa: PLC0415

        await asyncio.sleep(POLL_INTERVAL_SECONDS)
