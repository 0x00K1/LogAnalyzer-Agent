"""Security pattern groups used by the log analysis engine.

Patterns are compiled once at import time and reused across all analysis
calls for efficiency.
"""

from __future__ import annotations

import re
from typing import Dict, List

_SECURITY_PATTERN_GROUPS: Dict[str, List[re.Pattern[str]]] = {
    "auth_failures": [
        re.compile(r"failed password", re.IGNORECASE),
        re.compile(r"authentication failed", re.IGNORECASE),
        re.compile(r"invalid user", re.IGNORECASE),
        re.compile(r"login failed", re.IGNORECASE),
        re.compile(r"account locked", re.IGNORECASE),
        # Windows Event Log patterns
        re.compile(r"logon failure", re.IGNORECASE),
        re.compile(r"(?:\bEvent ID:\s*|\[Id:\s*)4625(?:\b|\])", re.IGNORECASE),
        re.compile(r"audit failure", re.IGNORECASE),
        re.compile(r"credential.{0,20}invalid", re.IGNORECASE),
        re.compile(r"pre-authentication.{0,20}failed", re.IGNORECASE),
    ],
    "access_violations": [
        re.compile(r"permission denied", re.IGNORECASE),
        re.compile(r"access denied", re.IGNORECASE),
        re.compile(r"unauthorized", re.IGNORECASE),
        re.compile(r"\bsudo:\b", re.IGNORECASE),
        # Windows Event Log patterns
        re.compile(r"privilege.{0,20}not held", re.IGNORECASE),
        re.compile(r"(?:\bEvent ID:\s*|\[Id:\s*)4673(?:\b|\])", re.IGNORECASE),
        re.compile(r"object access.{0,20}denied", re.IGNORECASE),
    ],
    "malicious_input": [
        re.compile(r"\.\./|%2e%2e%2f", re.IGNORECASE),
        re.compile(r"<script", re.IGNORECASE),
        re.compile(r"\bunion\b.{0,24}\bselect\b", re.IGNORECASE),
        re.compile(r"\bor\b\s+1=1", re.IGNORECASE),
        re.compile(r"powershell.{0,40}-enc", re.IGNORECASE),
        re.compile(r"cmd\.exe.{0,20}/c\b", re.IGNORECASE),
    ],
    "runtime_failures": [
        re.compile(r"segmentation fault", re.IGNORECASE),
        re.compile(r"\bpanic\b", re.IGNORECASE),
        re.compile(r"out of memory|oom", re.IGNORECASE),
        re.compile(r"kernel bug", re.IGNORECASE),
        # Windows crash indicators
        re.compile(r"\bblue\s?screen\b|\bBSOD\b", re.IGNORECASE),
        re.compile(r"application.{0,20}stopped responding", re.IGNORECASE),
        re.compile(r"(?:\bEvent ID:\s*|\[Id:\s*)1000(?:\b|\])", re.IGNORECASE),
        re.compile(r"unhandled exception", re.IGNORECASE),
    ],
    "service_disruption": [
        re.compile(r"service.{0,20}(stopped|failed|terminated)", re.IGNORECASE),
        re.compile(r"(?:\bEvent ID:\s*|\[Id:\s*)7034(?:\b|\])", re.IGNORECASE),
        re.compile(r"(?:\bEvent ID:\s*|\[Id:\s*)7031(?:\b|\])", re.IGNORECASE),
        re.compile(r"\bfirewall.{0,20}(blocked|dropped)\b", re.IGNORECASE),
        re.compile(r"connection.{0,20}(refused|reset|timed out)", re.IGNORECASE),
    ],
}
