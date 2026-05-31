"""Alert channels configuration and dispatch logic.

``_dispatch_alert_from_analysis`` references ``_desktop_user_alive`` and
``_post_desktop_path`` through ``sys.modules`` so that
``monkeypatch.setattr(bridge_main, "_desktop_user_alive", ...)`` is
picked up at call time.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import time
import uuid
from typing import Any, Dict, List, Optional

from .config import (
    AGENT_ID,
    ALERT_GROUP_WINDOW_SECONDS,
    ALERT_RATE_LIMIT_PER_MINUTE,
    LOCAL_ALERT_SAMPLE_LIMIT,
    LOCAL_ALERT_TEXT_LIMIT,
    RISK_SCORE_ALERT,
)
from .database import _get_json_setting, _record_alert_history, _set_setting
from .desktop import _desktop_user_alive as _desktop_user_alive_impl
from .desktop import _post_desktop_path as _post_desktop_path_impl
from .state import _alert_groups, _alert_lock, _rate_limit_window, state
from .utils import _now_iso


_CATEGORY_PRIORITY: Dict[str, int] = {
    "auth_failures": 100,
    "access_violations": 90,
    "malicious_input": 80,
    "service_disruption": 70,
    "runtime_failures": 60,
}


# ---------------------------------------------------------------------------
# Constants helpers
# ---------------------------------------------------------------------------

def _default_alert_channels() -> Dict[str, Any]:
    return {
        "notifications_enabled": True,
        "alerts_enabled": True,
    }


def _load_alert_channels() -> Dict[str, Any]:
    config = _get_json_setting("alert_channels", _default_alert_channels())
    merged = dict(_default_alert_channels())
    merged.update(config)
    return merged


def _save_alert_channels(config: Dict[str, Any]) -> Dict[str, Any]:
    current = _load_alert_channels()
    current.update(config)
    current["notifications_enabled"] = bool(current.get("notifications_enabled", True))
    current["alerts_enabled"] = bool(current.get("alerts_enabled", True))
    current = {
        "notifications_enabled": current["notifications_enabled"],
        "alerts_enabled": current["alerts_enabled"],
    }
    _set_setting("alert_channels", json.dumps(current))
    return current


def _redacted_alert_channels(config: Dict[str, Any]) -> Dict[str, Any]:
    return dict(config)


# ---------------------------------------------------------------------------
# Alert dedup key
# ---------------------------------------------------------------------------

def _generate_alert_dedup_key(
    payload: Dict[str, Any],
    identity: Optional[str] = None,
) -> str:
    source_agent = str(payload.get("source_agent") or payload.get("agent_id") or AGENT_ID)
    alert_type = str(payload.get("alert_type") or "log_alert")
    severity = str(payload.get("severity") or "UNKNOWN")
    subject = str(payload.get("subject") or "unknown")
    user_identity = str(
        identity or state.get("user_endpoint") or state.get("user_id") or "unknown"
    )
    raw = f"{source_agent}|{alert_type}|{severity}|{subject}|{user_identity}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _redact_samples(samples: List[str]) -> List[str]:
    redacted: List[str] = []
    for sample in samples[:LOCAL_ALERT_SAMPLE_LIMIT]:
        compact = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "<ip>", sample)
        compact = re.sub(r"\b[0-9a-f]{8,}\b", "<token>", compact, flags=re.IGNORECASE)
        redacted.append(compact[:LOCAL_ALERT_TEXT_LIMIT])
    return redacted


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

async def _dispatch_alert_from_analysis(
    analysis: Dict[str, Any],
    context: Dict[str, Any],
) -> Optional[str]:
    # Resolve potentially-monkeypatched helpers from the main module.
    _m = sys.modules.get("loganalyzer_local_bridge.main")
    _alive_fn = (
        getattr(_m, "_desktop_user_alive", _desktop_user_alive_impl)
        if _m is not None
        else _desktop_user_alive_impl
    )
    _post_fn = (
        getattr(_m, "_post_desktop_path", _post_desktop_path_impl)
        if _m is not None
        else _post_desktop_path_impl
    )

    risk_score = float(analysis.get("risk_score", 0.0) or 0.0)
    pattern_counts_map = analysis.get("pattern_counts", {}) or {}
    if not isinstance(pattern_counts_map, dict):
        pattern_counts_map = {}
    auth_failure_count = int(pattern_counts_map.get("auth_failures", 0) or 0)
    auth_failure_burst = auth_failure_count >= 5
    if risk_score < float(RISK_SCORE_ALERT) and not auth_failure_burst:
        return None

    # Security-focused override: repeated failed logons are actionable even when
    # generic severity remains below the global risk cutoff.
    if auth_failure_burst and risk_score < float(RISK_SCORE_ALERT):
        risk_score = float(RISK_SCORE_ALERT)

    categories = [
        key
        for key, value in pattern_counts_map.items()
        if int(value) > 0
    ]
    if not categories:
        return None

    categories = sorted(
        categories,
        key=lambda category: (
            _CATEGORY_PRIORITY.get(category, 0),
            int(pattern_counts_map.get(category, 0) or 0),
        ),
        reverse=True,
    )

    severity = "HIGH" if risk_score >= 85 else "MEDIUM" if risk_score >= 60 else "LOW"
    primary_category = categories[0]
    signatures = (
        analysis.get("top_signatures", [])
        if isinstance(analysis.get("top_signatures"), list)
        else []
    )
    top_signature = ""
    if signatures:
        top_signature = str(signatures[0].get("signature", ""))
    subject = str(context.get("subject") or context.get("source") or "local_source")

    group_raw = f"{subject}|{primary_category}|{top_signature}|{severity}"
    group_key = hashlib.sha256(group_raw.encode("utf-8")).hexdigest()

    async with _alert_lock:
        now = time.time()
        while _rate_limit_window and (now - _rate_limit_window[0]) > 60:
            _rate_limit_window.popleft()
        if len(_rate_limit_window) >= ALERT_RATE_LIMIT_PER_MINUTE:
            return None

        group_state = _alert_groups.get(group_key)
        if group_state is not None:
            last_seen = float(group_state.get("last_seen", 0))
            if (now - last_seen) <= ALERT_GROUP_WINDOW_SECONDS:
                # Same alert already dispatched within the suppression window.
                # Increment the grouped count so the payload reflects repeats,
                # but do NOT send another notification or consume a rate-limit slot.
                group_state["count"] = int(group_state.get("count", 0)) + 1
                group_state["last_seen"] = now
                _alert_groups[group_key] = group_state
                return None  # suppressed

        # First occurrence, or previous window expired — reset the group.
        group_state = {"first_seen": now, "last_seen": now, "count": 1}
        _alert_groups[group_key] = group_state
        _rate_limit_window.append(now)

    alert_id = f"alert-{uuid.uuid4()}"
    samples = _redact_samples(
        analysis.get("sample_matches", [])
        if isinstance(analysis.get("sample_matches"), list)
        else []
    )
    details = {
        "risk_score": risk_score,
        "risk_level": analysis.get("risk_level"),
        "categories": categories,
        "group_key": group_key,
        "group_count": int(_alert_groups.get(group_key, {}).get("count", 1)),
        "source_context": context,
        "sample_lines": samples,
        "pattern_counts": analysis.get("pattern_counts", {}),
        "severity_counts": analysis.get("severity_counts", {}),
    }
    notification_payload = {
        "type": "security_alert",
        "alert_type": "Security Notification",
        "user_id": str(state.get("user_id") or "unknown"),
        "message": f"LogAnalyzer detected suspicious activity in {subject}",
        "agent_id": AGENT_ID,
        "source_agent": AGENT_ID,
        "severity": severity,
        "timestamp": _now_iso(),
        "details": details,
    }

    channels = _load_alert_channels()
    user_alive = await _alive_fn()
    delivery: Dict[str, Any] = {"user_alive": user_alive}

    notification_sent = False
    if channels.get("notifications_enabled", True) and user_alive:
        notification_sent = await _post_fn("/agent/notifications", notification_payload)
    delivery["notifications"] = {"sent": notification_sent}

    alert_sent = False
    auth_key = str(state.get("auth_key") or "").strip()
    # Resolve user identity defensively — state values may be None when the
    # bridge has not yet completed its registration handshake.
    alert_user_id = str(state.get("user_id") or "unknown")
    alert_user_endpoint = str(state.get("user_endpoint") or "")
    should_send_alert = bool(
        auth_key
        and user_alive
        and (
            channels.get("alerts_enabled", True)
            or notification_sent
        )
    )
    if should_send_alert:
        alert_payload = {
            "user_id": alert_user_id,
            "user_endpoint": alert_user_endpoint,
            "agent_id": AGENT_ID,
            "source_agent": AGENT_ID,
            "auth_key": auth_key,
            "alert_id": alert_id,
            "alert_type": "Log Pattern Alert",
            "severity": severity,
            "subject": subject,
            "title": f"Suspicious log activity detected ({primary_category})",
            "description": str(
                analysis.get("summary") or notification_payload["message"]
            ),
            "details": details,
            "timestamp": _now_iso(),
        }
        alert_payload["dedup_key"] = _generate_alert_dedup_key(
            alert_payload, identity=str(state.get("user_endpoint") or "")
        )
        alert_sent = await _post_fn("/agent/alerts", alert_payload)
    delivery["alerts"] = {"sent": alert_sent, "auth_context": bool(auth_key)}

    _record_alert_history(alert_id, group_key, severity, notification_payload, delivery)
    return alert_id
