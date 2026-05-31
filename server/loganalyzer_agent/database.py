"""SQLite database operations for log entry storage and retrieval.

``DB_PATH`` is imported from config at module level and can be overridden
in tests via ``monkeypatch.setattr("loganalyzer_agent.database.DB_PATH", ...)``.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Dict

from .config import DB_PATH  # re-exported at module level — patch here for tests
from .utils import _now_iso

__all__ = [
    "DB_PATH",
    "_init_database",
    "_insert_log_entry",
    "_log_count",
    "_analyzed_lines_total",
    "_database_is_healthy",
]


def _init_database() -> None:
    """Create or migrate the logs table."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS logs ("
            "log_id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "source TEXT NOT NULL, "
            "severity_threshold TEXT, "
            "analyzed_lines INTEGER DEFAULT 0, "
            "matched_lines INTEGER DEFAULT 0, "
            "log_path TEXT, "
            "data TEXT NOT NULL, "
            "created_at TEXT NOT NULL"
            ")"
        )
        cursor = conn.execute("PRAGMA table_info(logs)")
        columns = {str(row[1]).lower() for row in cursor.fetchall()}

        migrations = [
            ("source", "ALTER TABLE logs ADD COLUMN source TEXT"),
            ("severity_threshold", "ALTER TABLE logs ADD COLUMN severity_threshold TEXT"),
            ("analyzed_lines", "ALTER TABLE logs ADD COLUMN analyzed_lines INTEGER DEFAULT 0"),
            ("matched_lines", "ALTER TABLE logs ADD COLUMN matched_lines INTEGER DEFAULT 0"),
            ("log_path", "ALTER TABLE logs ADD COLUMN log_path TEXT"),
            ("data", "ALTER TABLE logs ADD COLUMN data TEXT"),
            ("created_at", "ALTER TABLE logs ADD COLUMN created_at TEXT"),
        ]
        for column_name, alter_sql in migrations:
            if column_name not in columns:
                conn.execute(alter_sql)

        conn.execute(
            "UPDATE logs SET created_at = ? "
            "WHERE created_at IS NULL OR TRIM(created_at) = ''",
            (_now_iso(),),
        )
        conn.commit()


def _insert_log_entry(
    source: str,
    content: str,
    severity_threshold: str,
    analyzed_lines: int,
    matched_lines: int,
    log_path: str,
    raw_result: Dict[str, Any],
) -> None:
    """Persist a single log analysis result row."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO logs "
            "(source, severity_threshold, analyzed_lines, matched_lines, log_path, data, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                source,
                severity_threshold,
                max(0, int(analyzed_lines)),
                max(0, int(matched_lines)),
                log_path,
                json.dumps(raw_result, default=str),
                _now_iso(),
            ),
        )
        conn.commit()


def _log_count() -> int:
    """Return total number of stored log analysis records."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM logs")
        return int(cursor.fetchone()[0])


def _analyzed_lines_total() -> int:
    """Return the cumulative sum of analyzed_lines across all records."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COALESCE(SUM(analyzed_lines), 0) FROM logs")
        return int(cursor.fetchone()[0])


def _database_is_healthy() -> bool:
    """Return True if the SQLite connection succeeds."""
    try:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute("SELECT 1")
        return True
    except Exception:
        return False
