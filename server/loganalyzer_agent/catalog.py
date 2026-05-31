"""Task catalog, operation templates, and request-validation constants."""

from __future__ import annotations

import re
from typing import Optional


# ---------------------------------------------------------------------------
# Windows Event Log channel resolution
# ---------------------------------------------------------------------------
#
# Mirror of ``loganalyzer_local_bridge.scheduler._WINDOWS_EVENT_CHANNEL_MAP`` so
# the *server* can recognise event-log source aliases without importing the
# client bridge package. When a request names one of these aliases the agent
# routes the work through the local bridge — the only side that can actually
# call ``wevtutil`` / ``Get-WinEvent`` — and rejects fake-content requests on
# the remote-only path with a structured retryable error.

WINDOWS_EVENT_CHANNEL_MAP: dict[str, str] = {
    "windows-event-security": "Security",
    "security": "Security",
    "windows-event-application": "Application",
    "application": "Application",
    "windows-event-system": "System",
    "system": "System",
    "windows-event-defender": "Microsoft-Windows-Windows Defender/Operational",
    "defender": "Microsoft-Windows-Windows Defender/Operational",
    "windows defender": "Microsoft-Windows-Windows Defender/Operational",
    "windows-event-powershell": "Microsoft-Windows-PowerShell/Operational",
    "powershell": "Microsoft-Windows-PowerShell/Operational",
    "windows powershell": "Microsoft-Windows-PowerShell/Operational",
    "windows-event-sysmon": "Microsoft-Windows-Sysmon/Operational",
    "sysmon": "Microsoft-Windows-Sysmon/Operational",
}


def resolve_windows_event_channel(value: Optional[str]) -> str:
    """Return the canonical event-log channel for *value* or ``""`` when unknown.

    Accepts both the short alias (``"security"``) and the full channel name
    (``"Microsoft-Windows-Windows Defender/Operational"``) so callers can pass
    whichever form they have on hand.
    """
    if not value:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    direct = WINDOWS_EVENT_CHANNEL_MAP.get(text.lower())
    if direct:
        return direct
    # Already a canonical channel (case-insensitive match against values).
    for canonical in set(WINDOWS_EVENT_CHANNEL_MAP.values()):
        if canonical.lower() == text.lower():
            return canonical
    return ""


# Heuristic patterns used to detect when an orchestrator handed the user's
# request text to the agent as ``content`` instead of real log records. We
# only act on the heuristic when the request also names a Windows event-log
# source — false positives there are far cheaper than silently "analysing"
# the prompt itself and reporting a fake success.
_INSTRUCTION_VERBS = (
    "search", "analyze", "analyse", "check", "look", "find",
    "investigate", "examine", "inspect", "review", "scan", "audit",
    "hunt", "detect", "identify", "enumerate",
)
_INSTRUCTION_TEXT_RE = re.compile(
    r"^\s*(?:please\s+)?(?:" + "|".join(_INSTRUCTION_VERBS) + r")\b",
    re.IGNORECASE,
)
_LOG_TIMESTAMP_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|"
    r"\b[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b"
)


def looks_like_instruction_text(content: str) -> bool:
    """Best-effort detection of instruction text masquerading as log content.

    True when *content* (a) is short, (b) opens with an imperative verb that
    matches typical user phrasing ("Search the …", "Analyze the …"), and
    (c) contains no recognisable log timestamp anywhere. Used by the analyze
    / search handlers to refuse fake-content requests on event-log sources
    instead of returning a misleading "1 line analysed" success.
    """
    if not content:
        return False
    stripped = [line for line in content.splitlines() if line.strip()]
    if not stripped or len(stripped) > 10:
        return False
    if _LOG_TIMESTAMP_RE.search(content):
        return False
    return bool(_INSTRUCTION_TEXT_RE.match(stripped[0]))


class InvalidTaskParameterError(ValueError):
    """Raised inside an operation handler when a parameter is invalid.

    Carries a structured ``field`` hint so the route layer can emit a
    deterministic ``INVALID_PARAMETER`` (or ``MISSING_REQUIRED_PARAMETER``)
    response — which the orchestrator's response validator routes through
    the retryable fast-path instead of the ambiguous ``TASK_EXECUTION_ERROR``
    AI-classification tier.

    ``code`` lets a handler upgrade a particular failure to
    ``MISSING_REQUIRED_PARAMETER`` when the field is structurally absent
    rather than malformed.
    """

    def __init__(
        self,
        message: str,
        field: Optional[str] = None,
        code: str = "INVALID_PARAMETER",
    ) -> None:
        super().__init__(message)
        self.field = field
        self.code = code

# ---------------------------------------------------------------------------
# Task catalog
# ---------------------------------------------------------------------------

TASK_CATALOG = [
    {
        "operation": "analyze_logs",
        "description": (
            "Analyze logs from a Windows Event Log channel, a local file path, "
            "or an inline payload and return a structured severity / "
            "suspicious-event summary."
        ),
        "parameters": {
            "required": [],
            "optional": [
                "source",
                "event_source",
                "lookback_seconds",
                "max_events",
                "content",
                "severity_threshold",
                "log_path",
                "max_lines",
                "encoding",
            ],
            "schema": {
                "source": {
                    "type": "string",
                    "description": (
                        "Log source identifier. Aliases like 'security', "
                        "'system', 'defender', 'powershell', 'sysmon' are "
                        "auto-resolved to a Windows Event Log channel when "
                        "execution_mode='local_preferred' on a Windows host. "
                        "For file analysis, this is just a label."
                    ),
                },
                "event_source": {
                    "type": "string",
                    "description": (
                        "Explicit Windows Event Log alias or canonical "
                        "channel name (e.g. 'security', 'defender', "
                        "'Microsoft-Windows-PowerShell/Operational'). When "
                        "set, the agent retrieves events live via "
                        "wevtutil/Get-WinEvent through the local bridge — "
                        "DO NOT also pass the user request as 'content'."
                    ),
                },
                "lookback_seconds": {
                    "type": "integer",
                    "description": (
                        "Time window in seconds to scope an event-log query "
                        "(e.g. 21600 for 'last 6 hours', 43200 for 'last 12 "
                        "hours', 86400 for 'last 24 hours', 172800 for 'last "
                        "48 hours'). Required for event-log analysis to "
                        "produce a bounded, authoritative answer."
                    ),
                },
                "max_events": {
                    "type": "integer",
                    "description": (
                        "Cap on the number of events pulled from a Windows "
                        "Event Log channel (1-5000, default 1000). Ignored "
                        "for file/content analysis where 'max_lines' "
                        "controls the cap."
                    ),
                },
                "content": {
                    "type": "string",
                    "description": (
                        "Raw log content. Use ONLY when the orchestrator "
                        "already holds real log records — never echo the "
                        "user's instruction text here. For Windows event "
                        "logs always prefer 'event_source' + "
                        "'lookback_seconds' instead."
                    ),
                },
                "severity_threshold": {
                    "type": "string",
                    "description": "Severity threshold filter",
                },
                "log_path": {
                    "type": "string",
                    "description": "Optional path to local log file for hybrid execution",
                },
                "max_lines": {
                    "type": "integer",
                    "description": "Maximum number of lines to read from file",
                },
                "encoding": {
                    "type": "string",
                    "description": "Text encoding used for file reads",
                },
            },
            "note": (
                "Exactly one input source must be supplied: 'event_source' "
                "(Windows Event Log channel), 'log_path' (local file), or "
                "'content' (inline records). 'event_source' requires "
                "execution_mode='local_preferred' and a connected Windows "
                "bridge — the remote-only path will reject it with "
                "EVENT_LOG_HOST_UNSUPPORTED so the orchestrator can retry "
                "with the correct execution_mode. Sending the user's "
                "request as 'content' for an event-log source is rejected "
                "with INSTRUCTION_TEXT_AS_CONTENT."
            ),
        },
        "examples": [
            {"source": "auth.log", "content": "failed login"},
            {"log_path": "/var/log/auth.log", "max_lines": 500},
            {
                "event_source": "security",
                "lookback_seconds": 43200,
                "max_events": 2000,
                "severity_threshold": "warning",
            },
            {
                "event_source": "defender",
                "lookback_seconds": 172800,
                "max_events": 1000,
            },
        ],
        "endpoint": "/task",
        "supports_async": True,
        "estimated_duration": "500ms-15s",
        "estimated_duration_ms": {"min": 200, "typical": 2000, "max": 15000},
        "output_summary_schema": {
            "expected_keys": [
                "processed", "source", "analyzed_lines", "severity_counts",
                "summary", "risk_score", "risk_level", "evidence",
            ],
            "evidence_keys": [
                "analyzed_lines", "severity_counts", "risk_score",
                "suspicious_events", "top_signatures", "data_source_type",
                "event_log_channel", "lookback_seconds", "events_retrieved",
                "authoritative",
            ],
            "evidence_block": {
                "field": "evidence",
                "required_keys": [
                    "operation", "analyzed_lines", "severity_counts",
                    "had_input", "data_source_type", "authoritative",
                ],
                "description": (
                    "Proof-of-work payload. evidence.data_source_type names "
                    "the actual channel that was read (windows_event_log, "
                    "file, content). evidence.authoritative=true means the "
                    "agent successfully retrieved records from the source "
                    "the user named — false means the answer is shallow "
                    "and the orchestrator must retry. evidence.had_input + "
                    "evidence.events_retrieved together let validators "
                    "detect zero-work fake success structurally."
                ),
            },
            "description": (
                "Severity + security pattern analysis of supplied logs. "
                "analyzed_lines must reflect the input — analyzed_lines=0 with no "
                "content/log_path/event_source means the request was empty "
                "(retryable). For event-log requests evidence.authoritative=true "
                "AND evidence.events_retrieved>0 is the bar for a trustworthy "
                "answer, regardless of risk_level."
            ),
        },
        "requires_auth": False,
    },
    {
        "operation": "search_patterns",
        "description": (
            "Search a Windows Event Log channel, a local file, or inline "
            "content for text/regex patterns and return analyzed matches."
        ),
        "parameters": {
            "required": ["pattern"],
            "optional": [
                "patterns",
                "source",
                "event_source",
                "lookback_seconds",
                "max_events",
                "content",
                "severity_threshold",
                "log_path",
                "max_lines",
                "encoding",
                "pattern_mode",
                "case_sensitive",
            ],
            "schema": {
                "pattern": {"type": "string", "description": "Pattern to search for"},
                "patterns": {
                    "type": "array",
                    "description": (
                        "List of patterns — auto-joined as a regex alternation; "
                        "auto-upgrades pattern_mode to regex. Use when MindAI "
                        "extracted multiple keywords from the user request."
                    ),
                },
                "pattern_mode": {
                    "type": "string",
                    "description": "text|regex pattern evaluation mode",
                },
                "case_sensitive": {
                    "type": "boolean",
                    "description": "Case-sensitive pattern matching",
                },
                "source": {
                    "type": "string",
                    "description": (
                        "Log source identifier. Aliases like 'security', "
                        "'system', 'defender', 'powershell', 'sysmon' are "
                        "auto-resolved to a Windows Event Log channel."
                    ),
                },
                "event_source": {
                    "type": "string",
                    "description": (
                        "Explicit Windows Event Log alias / channel — same "
                        "semantics as for analyze_logs. Requires "
                        "execution_mode='local_preferred'."
                    ),
                },
                "lookback_seconds": {
                    "type": "integer",
                    "description": (
                        "Time window in seconds for an event-log search "
                        "(e.g. 21600 for the last 6 hours, 86400 for the "
                        "last 24 hours). Required when event_source/source "
                        "is a Windows Event Log channel."
                    ),
                },
                "max_events": {
                    "type": "integer",
                    "description": (
                        "Cap on events pulled from a Windows Event Log "
                        "channel (1-5000, default 1000)."
                    ),
                },
                "content": {
                    "type": "string",
                    "description": (
                        "Raw log content — never echo the user's "
                        "instruction text here. For event-log searches use "
                        "event_source + lookback_seconds instead."
                    ),
                },
                "severity_threshold": {
                    "type": "string",
                    "description": "Severity threshold filter",
                },
                "log_path": {
                    "type": "string",
                    "description": "Optional path to local log file for hybrid execution",
                },
                "max_lines": {
                    "type": "integer",
                    "description": "Maximum number of lines to read from file",
                },
                "encoding": {
                    "type": "string",
                    "description": "Text encoding used for file reads",
                },
            },
            "note": (
                "Either 'pattern' (single) or 'patterns' (list) is required; "
                "if both are given, the union is searched. Exactly one input "
                "source must be supplied: 'event_source' (Windows Event Log "
                "channel; needs execution_mode='local_preferred'), "
                "'log_path' (local file), or 'content' (inline records). "
                "Sending the user's request as 'content' for an event-log "
                "source is rejected with INSTRUCTION_TEXT_AS_CONTENT."
            ),
        },
        "examples": [
            {
                "pattern": "failed password",
                "pattern_mode": "text",
                "case_sensitive": False,
                "content": "failed password for invalid user admin",
            },
            {
                "pattern": r"(failed|invalid user|unauthorized)",
                "pattern_mode": "regex",
                "log_path": "/var/log/auth.log",
                "max_lines": 2000,
            },
            {
                "patterns": [
                    "Special privileges assigned",
                    "4672",
                    "4728",
                    "4732",
                ],
                "pattern_mode": "regex",
                "event_source": "security",
                "lookback_seconds": 43200,
                "max_events": 2000,
            },
            {
                "patterns": [
                    "ScriptBlock",
                    "Invoke-Expression",
                    "EncodedCommand",
                ],
                "pattern_mode": "regex",
                "event_source": "powershell",
                "lookback_seconds": 86400,
                "max_events": 1500,
            },
        ],
        "endpoint": "/task",
        "supports_async": True,
        "estimated_duration": "500ms-15s",
        "estimated_duration_ms": {"min": 200, "typical": 2000, "max": 15000},
        "output_summary_schema": {
            "expected_keys": [
                "processed", "source", "pattern", "searched_lines",
                "matched_lines", "matches", "summary", "evidence",
            ],
            "evidence_keys": [
                "pattern", "searched_lines", "matched_lines", "matches",
                "data_source_type", "event_log_channel", "lookback_seconds",
                "events_retrieved", "authoritative",
            ],
            "evidence_block": {
                "field": "evidence",
                "required_keys": [
                    "operation", "pattern", "searched_lines", "matched_lines",
                    "had_input", "data_source_type", "authoritative",
                ],
                "description": (
                    "Proof-of-work payload. evidence.data_source_type names "
                    "the channel that was actually read; "
                    "evidence.authoritative=true means the agent retrieved "
                    "records from the source the user named. "
                    "evidence.pattern must echo the request — if either "
                    "evidence.had_input is false or evidence.authoritative "
                    "is false, treat the response as retryable."
                ),
            },
            "description": (
                "Pattern hunt over logs. matched_lines=0 with searched_lines>0 is "
                "valid (no matches found). searched_lines=0 means no input was "
                "retrieved — retryable. For event-log searches, "
                "evidence.events_retrieved and evidence.authoritative must "
                "both indicate real work."
            ),
        },
        "requires_auth": False,
    },
    {
        "operation": "list_log_files",
        "description": (
            "Enumerate log files under the user's registered log_directory "
            "(or an explicit path inside connection allowed_roots). Returns "
            "lightweight per-file metadata so MindAI can chain a follow-up "
            "analyze_logs / search_patterns step without inventing paths."
        ),
        "parameters": {
            "required": [],
            "optional": [
                "path", "recursive", "extensions", "max_files",
            ],
            "schema": {
                "path": {
                    "type": "string",
                    "description": (
                        "Directory to list. When omitted, uses the connection's "
                        "log_directory / allowed_roots[0]."
                    ),
                },
                "recursive": {
                    "type": "boolean",
                    "description": "Recurse into subdirectories (default false).",
                },
                "extensions": {
                    "type": "array",
                    "description": (
                        "Filename extension filter (without leading dot). "
                        "Defaults to ['log','txt','out','err']. Pass [] to "
                        "match every file (still safety-clipped to max_files)."
                    ),
                },
                "max_files": {
                    "type": "integer",
                    "description": "Cap on returned entries (1-2000, default 200).",
                },
            },
            "note": (
                "Always restricted to the connection's allowed_roots — the "
                "operation cannot enumerate the host filesystem at large."
            ),
        },
        "examples": [
            {},
            {"path": "/var/log", "recursive": True, "max_files": 100},
            {"extensions": ["log", "json"]},
        ],
        "endpoint": "/task",
        "supports_async": True,
        "estimated_duration": "50ms-2s",
        "estimated_duration_ms": {"min": 50, "typical": 200, "max": 2000},
        "output_summary_schema": {
            "expected_keys": [
                "processed", "operation", "path", "recursive",
                "extension_filter", "max_files", "total_files",
                "total_size_bytes", "files", "evidence",
            ],
            "evidence_keys": ["path", "total_files", "total_size_bytes"],
            "evidence_block": {
                "field": "evidence",
                "required_keys": [
                    "operation", "path", "total_files", "total_size_bytes",
                    "had_input",
                ],
                "description": (
                    "Discovery proof-of-work payload. evidence.path echoes the "
                    "directory the agent actually scanned; "
                    "evidence.scope_truncated=true means max_files was hit and "
                    "more files exist beyond what was returned."
                ),
            },
            "description": (
                "Directory listing of log files. total_files=0 with "
                "had_input=true is a legitimate 'directory exists but is "
                "empty / nothing matched the filter' answer."
            ),
        },
        "requires_auth": False,
    },
    {
        "operation": "health_check",
        "description": "Run internal health diagnostics and return component status",
        "parameters": {
            "required": [],
            "optional": ["check_type"],
            "schema": {
                "check_type": {
                    "type": "string",
                    "description": "quick|full diagnostics mode",
                }
            },
        },
        "examples": [{"check_type": "quick"}],
        "endpoint": "/task",
        "supports_async": True,
        "estimated_duration": "100ms-1s",
        "estimated_duration_ms": {"min": 100, "typical": 200, "max": 1000},
        "output_summary_schema": {
            "expected_keys": ["status", "components", "timestamp"],
            "evidence_keys": ["components"],
            "description": (
                "Diagnostic snapshot — only choose this operation when the user "
                "explicitly asks about agent health. Returning health_check output "
                "for any other request must be treated as fake success."
            ),
        },
        "requires_auth": False,
    },
]

# ---------------------------------------------------------------------------
# Recommended task templates (shown in /tasks/info)
# ---------------------------------------------------------------------------

RECOMMENDED_TASK_TEMPLATES = [
    {
        "id": "failed_login_hunt",
        "name": "Failed Login Hunt",
        "operation": "search_patterns",
        "description": "Find authentication failures and invalid-user login attempts",
        "parameters": {
            "pattern": r"(failed password|authentication failed|invalid user|login failed)",
            "pattern_mode": "regex",
            "case_sensitive": False,
            "severity_threshold": "warning",
        },
    },
    {
        "id": "privilege_abuse_hunt",
        "name": "Privilege Abuse Hunt",
        "operation": "search_patterns",
        "description": "Find sudo/access denied/unauthorized privilege escalation indicators",
        "parameters": {
            "pattern": r"(sudo:|permission denied|access denied|unauthorized)",
            "pattern_mode": "regex",
            "case_sensitive": False,
            "severity_threshold": "warning",
        },
    },
    {
        "id": "injection_hunt",
        "name": "Injection Hunt",
        "operation": "search_patterns",
        "description": "Detect path traversal, XSS, and SQLi-like suspicious inputs",
        "parameters": {
            "pattern": r"(\.\./|%2e%2e%2f|<script|union.{0,24}select|\bor\b\s+1=1)",
            "pattern_mode": "regex",
            "case_sensitive": False,
            "severity_threshold": "warning",
        },
    },
    {
        "id": "crash_panic_hunt",
        "name": "Crash/Panic Hunt",
        "operation": "search_patterns",
        "description": "Find fatal runtime faults, panics, OOM, and kernel bugs",
        "parameters": {
            "pattern": r"(fatal|panic|segmentation fault|out of memory|oom|kernel bug)",
            "pattern_mode": "regex",
            "case_sensitive": False,
            "severity_threshold": "error",
        },
    },
    {
        "id": "custom_text_or_regex_hunt",
        "name": "Custom Pattern Hunt",
        "operation": "search_patterns",
        "description": "Run user-defined text or regex patterns against logs",
        "parameters": {
            "pattern": "replace-with-your-pattern",
            "pattern_mode": "text",
            "case_sensitive": False,
            "severity_threshold": "info",
        },
    },
    {
        "id": "windows_security_privilege_hunt",
        "name": "Windows Security Privilege Hunt",
        "operation": "search_patterns",
        "description": (
            "Hunt the Windows Security event log for privilege-escalation "
            "indicators. Requires execution_mode='local_preferred'."
        ),
        "parameters": {
            "patterns": [
                "Special privileges assigned",
                "4672",
                "4728",
                "4732",
                "4756",
            ],
            "pattern_mode": "regex",
            "case_sensitive": False,
            "event_source": "security",
            "lookback_seconds": 43200,
            "max_events": 2000,
        },
    },
    {
        "id": "windows_defender_malware_hunt",
        "name": "Windows Defender Malware Hunt",
        "operation": "search_patterns",
        "description": (
            "Search the Windows Defender operational log for malware / "
            "threat detections. Requires execution_mode='local_preferred'."
        ),
        "parameters": {
            "patterns": [
                "Threat detected",
                "threat was detected",
                "malware",
                "Defender detected",
                "Trojan",
            ],
            "pattern_mode": "regex",
            "case_sensitive": False,
            "event_source": "defender",
            "lookback_seconds": 172800,
            "max_events": 1000,
        },
    },
    {
        "id": "windows_powershell_suspicious_hunt",
        "name": "Windows PowerShell Suspicious Activity Hunt",
        "operation": "search_patterns",
        "description": (
            "Look for suspicious PowerShell script-block / encoded-command "
            "activity. Requires execution_mode='local_preferred'."
        ),
        "parameters": {
            "patterns": [
                "ScriptBlock",
                "Invoke-Expression",
                "EncodedCommand",
                "DownloadString",
                "FromBase64String",
                "IEX",
            ],
            "pattern_mode": "regex",
            "case_sensitive": False,
            "event_source": "powershell",
            "lookback_seconds": 86400,
            "max_events": 1500,
        },
    },
    {
        "id": "windows_system_service_failure_analysis",
        "name": "Windows System Service Failure Analysis",
        "operation": "analyze_logs",
        "description": (
            "Analyze the Windows System event log for service failures, "
            "driver crashes, and unexpected shutdowns. Requires "
            "execution_mode='local_preferred'."
        ),
        "parameters": {
            "event_source": "system",
            "lookback_seconds": 21600,
            "max_events": 2000,
            "severity_threshold": "warning",
        },
    },
]

# ---------------------------------------------------------------------------
# Operation / request validation constants
# ---------------------------------------------------------------------------

TASK_ID_PATTERN = re.compile(r"^[a-zA-Z0-9_-]+$")
VALID_TASK_PRIORITIES = {"low", "normal", "high", "urgent"}
SUPPORTED_TASK_OPERATIONS = {task["operation"] for task in TASK_CATALOG}
SUPPORTED_EXECUTION_MODES = {"local_preferred", "remote_only"}
VALID_SEVERITY_THRESHOLDS = {"critical", "error", "warning", "info", "debug"}
VALID_CHECK_TYPES = {"quick", "full"}
VALID_RISK_LEVELS = {"low", "medium", "high"}
