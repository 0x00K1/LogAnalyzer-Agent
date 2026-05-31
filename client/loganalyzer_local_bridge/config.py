"""Configuration constants for the LogAnalyzer Local Bridge.

All values are resolved from environment variables at import time so that
``monkeypatch.setenv`` in tests affects them before this module is first
imported.  For *path* constants (``DB_PATH``, ``PLUGIN_ROOT``) tests patch
``loganalyzer_local_bridge.main.DB_PATH`` (the re-exported name) and the
database/plugin helpers retrieve it via a lazy ``sys.modules`` lookup.
"""

from __future__ import annotations

import os
from pathlib import Path

APP_VERSION = "0.1.0"
BRIDGE_NAME = "LogAnalyzer Local Bridge"
AGENT_ID = os.getenv("LOGANALYZER_AGENT_ID", "loganalyzer-001")
PLUGIN_ID = os.getenv("LOGANALYZER_LOCAL_PLUGIN_ID", "loganalyzer-plugin")
SIGNING_KEY = os.getenv(
    "LOGANALYZER_PLUGIN_SIGNING_KEY",
    os.getenv("AGENT_KEY", "test-agent-003"),
)
DEFAULT_PORT = int(os.getenv("LOGANALYZER_LOCAL_BRIDGE_PORT", "8727"))
DEFAULT_HOST = os.getenv("LOGANALYZER_LOCAL_BRIDGE_HOST", "127.0.0.1")
DB_PATH = Path(
    os.getenv(
        "LOGANALYZER_LOCAL_BRIDGE_DB",
        str(Path.home() / ".aegismesh" / "loganalyzer_bridge.sqlite"),
    )
)
PLUGIN_ROOT = Path(
    os.getenv(
        "LOGANALYZER_LOCAL_PLUGIN_DIR",
        str(Path.home() / ".aegismesh" / "plugins" / "loganalyzer"),
    )
)
POLL_INTERVAL_SECONDS = max(1, int(os.getenv("LOGANALYZER_LOCAL_POLL_INTERVAL_SECONDS", "2")))
REMOTE_ENABLED = os.getenv("LOGANALYZER_LOCAL_REMOTE_ENABLED", "true").strip().lower() in {
    "1",
    "true",
    "yes",
    "on",
}
COLLECTION_AUTO_START = os.getenv(
    "LOGANALYZER_LOCAL_COLLECTION_AUTO_START", "true"
).strip().lower() in {"1", "true", "yes", "on"}
RISK_SCORE_ALERT = max(0, min(100, int(os.getenv("RISK_SCORE_ALERT", "70"))))
ALERT_GROUP_WINDOW_SECONDS = max(
    10,
    int(os.getenv("LOGANALYZER_LOCAL_ALERT_GROUP_WINDOW_SECONDS", "120")),
)
ALERT_RATE_LIMIT_PER_MINUTE = max(
    1,
    int(os.getenv("LOGANALYZER_LOCAL_ALERT_RATE_LIMIT_PER_MINUTE", "12")),
)
ALERT_USER_STATUS_CHECK = os.getenv(
    "LOGANALYZER_LOCAL_ALERT_USER_STATUS_CHECK", "true"
).strip().lower() in {"1", "true", "yes", "on"}
SCHEDULE_MIN_INTERVAL_SECONDS = max(
    10,
    int(os.getenv("LOGANALYZER_LOCAL_SCHEDULE_MIN_INTERVAL_SECONDS", "60")),
)
LOCAL_API_TOKEN_ENV = os.getenv("LOGANALYZER_LOCAL_API_TOKEN", "").strip()
LOCAL_ALERT_SAMPLE_LIMIT = max(
    1,
    int(os.getenv("LOGANALYZER_LOCAL_ALERT_SAMPLE_LIMIT", "3")),
)
LOCAL_ALERT_TEXT_LIMIT = max(
    80,
    int(os.getenv("LOGANALYZER_LOCAL_ALERT_TEXT_LIMIT", "240")),
)

# Computed here without importing utils (avoids circular dependency).
# Logic mirrors utils._parse_allowed_roots("").
_ALLOWED_ROOTS_RAW = os.getenv("LOGANALYZER_LOCAL_ALLOWED_ROOTS", "").strip()
DEFAULT_ALLOWED_ROOTS: list = (
    [Path(p.strip()).resolve() for p in _ALLOWED_ROOTS_RAW.split(",") if p.strip()]
    if _ALLOWED_ROOTS_RAW
    else []
)
