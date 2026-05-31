"""SQLite persistence layer for the LogAnalyzer Local Bridge.

``DB_PATH`` is resolved lazily at call time via the main module so that
``monkeypatch.setattr(bridge_main, "DB_PATH", tmp_path / "bridge.sqlite")``
in tests is reflected by every function here.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, Optional

from .config import DB_PATH as _CONFIG_DB_PATH
from .config import LOCAL_API_TOKEN_ENV
from .utils import _merge_allowed_roots, _now_iso


# ---------------------------------------------------------------------------
# Lazy DB_PATH helper
# ---------------------------------------------------------------------------

def _db_path() -> Path:
    """Return the current DB_PATH, honouring any monkeypatch on bridge_main."""
    m = sys.modules.get("loganalyzer_local_bridge.main")
    return Path(getattr(m, "DB_PATH", _CONFIG_DB_PATH)) if m is not None else _CONFIG_DB_PATH


# ---------------------------------------------------------------------------
# Schema init
# ---------------------------------------------------------------------------

def _init_db() -> None:
    db = _db_path()
    db.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS plugins ("
            "plugin_id TEXT PRIMARY KEY, "
            "version TEXT NOT NULL, "
            "state TEXT NOT NULL, "
            "path TEXT, "
            "last_error TEXT, "
            "updated_at TEXT NOT NULL"
            ")"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS bridge_session ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "user_id TEXT NOT NULL, "
            "server_base_url TEXT NOT NULL, "
            "bridge_access_token TEXT NOT NULL, "
            "user_endpoint TEXT, "
            "auth_key TEXT, "
            "allowed_roots TEXT, "
            "updated_at TEXT NOT NULL"
            ")"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS local_settings ("
            "key TEXT PRIMARY KEY, "
            "value TEXT NOT NULL, "
            "updated_at TEXT NOT NULL"
            ")"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS collector_sources ("
            "source_id TEXT PRIMARY KEY, "
            "source_type TEXT NOT NULL, "
            "config_json TEXT NOT NULL, "
            "enabled INTEGER NOT NULL DEFAULT 1, "
            "updated_at TEXT NOT NULL"
            ")"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS collector_offsets ("
            "source_id TEXT PRIMARY KEY, "
            "cursor TEXT, "
            "updated_at TEXT NOT NULL"
            ")"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS scan_schedules ("
            "schedule_id TEXT PRIMARY KEY, "
            "name TEXT NOT NULL, "
            "enabled INTEGER NOT NULL DEFAULT 1, "
            "interval_seconds INTEGER NOT NULL, "
            "targets_json TEXT NOT NULL, "
            "query_json TEXT NOT NULL, "
            "severity_threshold TEXT, "
            "max_lines INTEGER NOT NULL DEFAULT 1000, "
            "lookback_seconds INTEGER NOT NULL DEFAULT 3600, "
            "next_run_at TEXT NOT NULL, "
            "last_run_at TEXT, "
            "created_at TEXT NOT NULL, "
            "updated_at TEXT NOT NULL"
            ")"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS scan_runs ("
            "run_id TEXT PRIMARY KEY, "
            "schedule_id TEXT, "
            "status TEXT NOT NULL, "
            "result_json TEXT, "
            "started_at TEXT NOT NULL, "
            "completed_at TEXT"
            ")"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS alert_history ("
            "alert_id TEXT PRIMARY KEY, "
            "group_key TEXT, "
            "source TEXT, "
            "severity TEXT, "
            "payload_json TEXT NOT NULL, "
            "delivery_json TEXT, "
            "created_at TEXT NOT NULL"
            ")"
        )

        columns = {
            str(row[1]).lower()
            for row in conn.execute("PRAGMA table_info(bridge_session)").fetchall()
        }
        if "allowed_roots" not in columns:
            conn.execute("ALTER TABLE bridge_session ADD COLUMN allowed_roots TEXT")
        if "auth_key" not in columns:
            conn.execute("ALTER TABLE bridge_session ADD COLUMN auth_key TEXT")
        conn.commit()


# ---------------------------------------------------------------------------
# Plugin state
# ---------------------------------------------------------------------------

def _set_plugin_state(
    plugin_id: str,
    version: str,
    plugin_state: str,
    path: Optional[str] = None,
    last_error: Optional[str] = None,
) -> None:
    with sqlite3.connect(_db_path()) as conn:
        conn.execute(
            "INSERT INTO plugins (plugin_id, version, state, path, last_error, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(plugin_id) DO UPDATE SET "
            "version=excluded.version, state=excluded.state, path=excluded.path, "
            "last_error=excluded.last_error, updated_at=excluded.updated_at",
            (plugin_id, version, plugin_state, path, last_error, _now_iso()),
        )
        conn.commit()


def _get_plugin_state(plugin_id: str) -> Dict[str, Any]:
    with sqlite3.connect(_db_path()) as conn:
        row = conn.execute(
            "SELECT plugin_id, version, state, path, last_error, updated_at "
            "FROM plugins WHERE plugin_id = ?",
            (plugin_id,),
        ).fetchone()
    if not row:
        return {
            "plugin_id": plugin_id,
            "version": "",
            "state": "missing",
            "path": None,
            "last_error": None,
            "updated_at": _now_iso(),
        }
    return {
        "plugin_id": row[0],
        "version": row[1],
        "state": row[2],
        "path": row[3],
        "last_error": row[4],
        "updated_at": row[5],
    }


# ---------------------------------------------------------------------------
# Bridge session
# ---------------------------------------------------------------------------

def _save_bridge_session() -> None:
    # Import state lazily to avoid circular import at module load time.
    from .state import state  # noqa: PLC0415

    if (
        not state["server_base_url"]
        or not state["bridge_access_token"]
        or not state.get("remote_enabled", False)
    ):
        return
    # Determine whether we have enough state worth persisting.
    # A "full" session has a server registration token; a "partial" session
    # has at least a user_endpoint so the bridge can auto-recover after
    # restart even when /bridge/session/apply never completed.
    _user_endpoint = str(state.get("user_endpoint") or "").strip()
    _has_full = (
        bool(state.get("server_base_url"))
        and bool(state.get("bridge_access_token"))
        and state.get("remote_enabled", False)
    )
    _has_partial = bool(_user_endpoint)
    if not _has_full and not _has_partial:
        return
    with sqlite3.connect(_db_path()) as conn:
        conn.execute("DELETE FROM bridge_session")
        conn.execute(
            "INSERT INTO bridge_session "
            "(user_id, server_base_url, bridge_access_token, user_endpoint, auth_key, allowed_roots, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                state["user_id"],
                state["server_base_url"],
                state["bridge_access_token"],
                state["user_endpoint"],
                state.get("auth_key", ""),
                json.dumps(state.get("allowed_roots", [])),
                _now_iso(),
            ),
        )
        conn.commit()


def _clear_bridge_session() -> None:
    from .state import state  # noqa: PLC0415

    state["server_base_url"] = ""
    state["bridge_access_token"] = ""
    state["user_id"] = ""
    with sqlite3.connect(_db_path()) as conn:
        conn.execute("DELETE FROM bridge_session")
        conn.commit()


def _load_bridge_session() -> None:
    from .state import state  # noqa: PLC0415

    with sqlite3.connect(_db_path()) as conn:
        row = conn.execute(
            "SELECT user_id, server_base_url, bridge_access_token, user_endpoint, "
            "COALESCE(auth_key, ''), COALESCE(allowed_roots, '[]') "
            "FROM bridge_session ORDER BY id DESC LIMIT 1"
        ).fetchone()
    if not row:
        return
    state["user_id"] = row[0]
    state["server_base_url"] = row[1]
    state["bridge_access_token"] = row[2]
    state["user_endpoint"] = row[3] or ""
    state["auth_key"] = row[4] or ""
    try:
        parsed_roots = json.loads(row[5]) if row[5] else []
    except Exception:
        parsed_roots = []
    state["allowed_roots"] = _merge_allowed_roots(parsed_roots)


# ---------------------------------------------------------------------------
# Local settings
# ---------------------------------------------------------------------------

def _get_setting(key: str, default: str = "") -> str:
    with sqlite3.connect(_db_path()) as conn:
        row = conn.execute(
            "SELECT value FROM local_settings WHERE key = ?",
            (key,),
        ).fetchone()
    if not row:
        return default
    return str(row[0] or default)


def _set_setting(key: str, value: str) -> None:
    with sqlite3.connect(_db_path()) as conn:
        conn.execute(
            "INSERT INTO local_settings (key, value, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (key, value, _now_iso()),
        )
        conn.commit()


def _get_json_setting(key: str, default: Dict[str, Any]) -> Dict[str, Any]:
    raw = _get_setting(key, "")
    if not raw:
        return dict(default)
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else dict(default)
    except Exception:
        return dict(default)


def _ensure_local_api_token() -> str:
    from .state import state  # noqa: PLC0415

    token = LOCAL_API_TOKEN_ENV or _get_setting("local_api_token", "")
    if token:
        state["local_api_token"] = token
        if not LOCAL_API_TOKEN_ENV:
            _set_setting("local_api_token", token)
        return token
    token = secrets.token_urlsafe(32)
    _set_setting("local_api_token", token)
    state["local_api_token"] = token
    return token


# ---------------------------------------------------------------------------
# Alert history
# ---------------------------------------------------------------------------

def _record_alert_history(
    alert_id: str,
    group_key: str,
    severity: str,
    payload: Dict[str, Any],
    delivery: Dict[str, Any],
) -> None:
    with sqlite3.connect(_db_path()) as conn:
        conn.execute(
            "INSERT INTO alert_history "
            "(alert_id, group_key, source, severity, payload_json, delivery_json, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                alert_id,
                group_key,
                str(payload.get("subject") or payload.get("source") or "unknown"),
                severity,
                json.dumps(payload),
                json.dumps(delivery),
                _now_iso(),
            ),
        )
        conn.commit()


# ---------------------------------------------------------------------------
# Collector offsets
# ---------------------------------------------------------------------------

def _offset_get(source_id: str) -> str:
    with sqlite3.connect(_db_path()) as conn:
        row = conn.execute(
            "SELECT cursor FROM collector_offsets WHERE source_id = ?",
            (source_id,),
        ).fetchone()
    return str(row[0] or "") if row else ""


def _offset_set(source_id: str, cursor: str) -> None:
    with sqlite3.connect(_db_path()) as conn:
        conn.execute(
            "INSERT INTO collector_offsets (source_id, cursor, updated_at) VALUES (?, ?, ?) "
            "ON CONFLICT(source_id) DO UPDATE SET cursor = excluded.cursor, updated_at = excluded.updated_at",
            (source_id, cursor, _now_iso()),
        )
        conn.commit()


# ---------------------------------------------------------------------------
# Scan runs
# ---------------------------------------------------------------------------

def _record_scan_run(
    run_id: str,
    schedule_id: Optional[str],
    status: str,
    result: Dict[str, Any],
    started_at: str,
) -> None:
    with sqlite3.connect(_db_path()) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO scan_runs "
            "(run_id, schedule_id, status, result_json, started_at, completed_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (run_id, schedule_id or "", status, json.dumps(result), started_at, _now_iso()),
        )
        conn.commit()
