"""Configuration for LogAnalyzer Agent."""

import os
from typing import List
from urllib.parse import urlparse


def _parse_bool(name: str, default: bool) -> bool:
    """Parse a boolean environment variable."""
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(name: str, default: int) -> int:
    """Parse an integer environment variable with safe fallback."""
    value = os.getenv(name)
    if value is None:
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _parse_csv(name: str, default_list: List[str]) -> List[str]:
    """Parse a comma-separated environment variable list."""
    value = os.getenv(name)
    if value is None:
        return list(default_list)
    parsed = [item.strip() for item in value.split(",") if item.strip()]
    return parsed or list(default_list)


ARCP_URL = os.getenv("ARCP_URL", "http://arcp:8001")
AGENT_ID = os.getenv("AGENT_ID", "loganalyzer-001")
AGENT_TYPE = os.getenv("AGENT_TYPE", "security")
HOST = os.getenv("HOST", "localhost")
PORT = _parse_int("PORT", 8020)
DB_PATH = os.getenv("DB_PATH", "/data/logs_db.sqlite")
ENDPOINT_URL = os.getenv("ENDPOINT_URL", f"http://localhost:{PORT}")
AGENT_KEY = os.getenv("AGENT_KEY", "test-agent-003")
METRICS_PORT = _parse_int("METRICS_PORT", 8025)

# ARCP transport and security settings
ARCP_FALLBACK_URLS = _parse_csv(
    "ARCP_FALLBACK_URLS",
    ["https://localhost", "http://host.docker.internal", "https://host.docker.internal"],
)
ARCP_VERIFY_SSL = _parse_bool("ARCP_VERIFY_SSL", False)
ARCP_HOST_HEADER = os.getenv("ARCP_HOST_HEADER", "localhost")
_parsed_arcp_url = urlparse(ARCP_URL)
_default_dpop_scheme = _parsed_arcp_url.scheme or "http"
ARCP_DPOP_SCHEME = os.getenv("ARCP_DPOP_SCHEME", _default_dpop_scheme)
ARCP_DPOP_HOST = os.getenv("ARCP_DPOP_HOST", ARCP_HOST_HEADER)
ARCP_REQUEST_TIMEOUT = _parse_int("ARCP_REQUEST_TIMEOUT", 30)

# TPR polling and validation payload settings
TPR_POLL_TIMEOUT_SECONDS = _parse_int("TPR_POLL_TIMEOUT_SECONDS", 300)
TPR_POLL_INTERVAL_SECONDS = _parse_int("TPR_POLL_INTERVAL_SECONDS", 2)
CONTAINER_IMAGE_PRIMARY = os.getenv(
    "CONTAINER_IMAGE_PRIMARY", "aegismesh-loganalyzer:latest"
)
CONTAINER_IMAGE_FALLBACK = os.getenv("CONTAINER_IMAGE_FALLBACK", "busybox:latest")

# Local/hybrid mode configuration
LOGANALYZER_LOCAL_AGENT_ENABLED = _parse_bool("LOGANALYZER_LOCAL_AGENT_ENABLED", False)
LOGANALYZER_LOCAL_BRIDGE_ENDPOINT = os.getenv(
    "LOGANALYZER_LOCAL_BRIDGE_ENDPOINT",
    "http://127.0.0.1:8727",
)
LOGANALYZER_LOCAL_BRIDGE_MIN_VERSION = os.getenv(
    "LOGANALYZER_LOCAL_BRIDGE_MIN_VERSION",
    "0.1.0",
)
LOGANALYZER_LOCAL_PLUGIN_ID = os.getenv(
    "LOGANALYZER_LOCAL_PLUGIN_ID",
    "loganalyzer-plugin",
)
LOGANALYZER_PLUGIN_SIGNING_KEY = os.getenv("LOGANALYZER_PLUGIN_SIGNING_KEY", AGENT_KEY)
LOGANALYZER_PLUGIN_BASE_URL = os.getenv(
    "LOGANALYZER_PLUGIN_BASE_URL",
    "https://downloads.aegismesh.local/loganalyzer",
)
LOGANALYZER_BRIDGE_SESSION_TTL_SECONDS = _parse_int(
    "LOGANALYZER_BRIDGE_SESSION_TTL_SECONDS",
    600,
)
LOGANALYZER_BRIDGE_ACCESS_TTL_SECONDS = _parse_int(
    "LOGANALYZER_BRIDGE_ACCESS_TTL_SECONDS",
    1800,
)
LOGANALYZER_LOCAL_SYNC_WAIT_SECONDS = _parse_int(
    "LOGANALYZER_LOCAL_SYNC_WAIT_SECONDS",
    30,
)

# Agent metadata
AGENT_NAME = "LogAnalyzer Agent"
AGENT_VERSION = "1.0.0"
AGENT_CAPABILITIES = [
    "log_parsing",
    "anomaly_detection",
    "log_analysis",
    "pattern_recognition",
    "local_log_analysis",
]
AGENT_FEATURES = [
    "task_execution",
    "connection_management",
    "prometheus_metrics",
    "agent_search",
    "local_agent_bridge",
    "plugin_management",
]
AGENT_CONTEXT_BRIEF = (
    "LogAnalyzer performs automated log parsing, anomaly detection, and "
    "operational telemetry analysis for security and monitoring workflows."
)
AGENT_AI_CONTEXT = """
LogAnalyzer Agent - AI Context

Purpose: Analyze log payloads and return structured summaries.

POST /task — core endpoint:
  { "task_id": "...", "operation": "analyze_logs|search_patterns|list_log_files|health_check",
    "parameters": { "event_source": "security", "lookback_seconds": 86400, "max_events": 2000,
                    "patterns": [...], "pattern_mode": "regex" },
    "execution_mode": "local_preferred" }
GET /task/status/{task_id} — poll async task state.

Execution: execution_mode defaults to "remote_only". Use "local_preferred" to route through local bridge.

Error Codes:
- UNSUPPORTED_OPERATION: invalid operation name.
- INVALID_PARAMETER / MISSING_REQUIRED_PARAMETER: fix field in error.field and retry.
- TASK_EXECUTION_ERROR: runtime crash.

Evidence Block: Responses include "evidence" (operation, source, analyzed_lines, searched_lines,
matched_lines, had_input). Treat had_input=false as fake-success.

Task Operations:
- analyze_logs: pick ONE input — event_source (Windows channel), log_path (file), or content
  (inline). Params: lookback_seconds, max_events, severity_threshold, max_lines. Returns risk_score 0-100.
- search_patterns: requires pattern or patterns list. Same inputs + pattern_mode (text|regex),
  case_sensitive. Filters matching lines then runs analyze_logs on them.
- list_log_files: params: path, recursive, extensions, max_files. Use when user asks "what logs exist".
- health_check: params: check_type (quick|full).

Windows Event Log Hints (CRITICAL):
- For any Windows channel request use event_source (not content/log_path) and MUST set
  execution_mode="local_preferred". Without it the agent returns EVENT_LOG_HOST_UNSUPPORTED.
- Pass lookback_seconds (86400=24h, 43200=12h, 172800=48h) and max_events=1000-2000.
- DO NOT pass user request text as "content" — causes INSTRUCTION_TEXT_AS_CONTENT + fake-success.
- event_source aliases:
    "security"    → Security log (logon/logoff, failed logins, privilege use)
    "system"      → System log (services, drivers, OS components)
    "application" → Application log
    "defender"    → Windows Defender/Operational
    "powershell"  → PowerShell/Operational
    "sysmon"      → Sysmon/Operational (if installed)
- Pattern examples (always use pattern_mode="regex" with lists):
    Failed logins (4625):  ["Audit Failure","4625","An account failed to log on"]
    Privilege escalation:  ["Special privileges assigned","4672","4728","4732"]
    PowerShell suspicious: ["ScriptBlock","EncodedCommand","Invoke-Expression","FromBase64String"]
    Defender detections:   ["Threat detected","malware","Trojan"]
    Service failures:      ["Service Control Manager","7034","7031","terminated unexpectedly"]
- "Audit Failure" is in every failed-login event. Do NOT use "failed login"/"login failure" —
  those strings are absent from Windows event log text.

Trust Signals:
- evidence.data_source_type must be "windows_event_log" for event-log requests (not "file"/"content").
- evidence.authoritative=true: real records retrieved. false=shallow result → retry (widen lookback,
  fix event_source, or add execution_mode="local_preferred").
- evidence.events_retrieved=0 + authoritative=false is a retryable failure, NOT "no findings".

Event-Log Error Codes (all retryable):
- EVENT_LOG_HOST_UNSUPPORTED: add execution_mode="local_preferred" and retry.
- INSTRUCTION_TEXT_AS_CONTENT: replace content with event_source+lookback_seconds and retry.
- EVENT_LOG_QUERY_RETURNED_EMPTY: widen lookback_seconds; do NOT report "no findings".
- EVENT_LOG_QUERY_FAILED: wevtutil/Get-WinEvent errored.

Multi-Agent Hints:
- list_log_files when user asks "what logs are available".
- search_patterns for IOCs/keywords; analyze_logs for full-file severity analysis.
- Chain with VulnIntel to correlate log anomalies with CVE findings.
""".strip()
AGENT_OWNER = "AegisMesh System"

# =============================================================================
# DESKTOP HTTP SERVER — PATH CONSTANTS
# See agents/DESKTOP_HTTP_CONTRACT.md for full schema and usage.
# Base URL comes from user_endpoint stored per user (e.g. http://host.docker.internal:8080).
# Usage: f"{user_endpoint}{DESKTOP_PATH_ALERTS}"
# =============================================================================
DESKTOP_PATH_ALERTS               = "/agent/alerts"
DESKTOP_PATH_USER_STATUS          = "/agent/user/status"
DESKTOP_PATH_CONNECTION_RESPONSE  = "/agent/connection/response"
DESKTOP_PATH_NOTIFICATIONS        = "/agent/notifications"
DESKTOP_PATH_HEALTH               = "/health"
