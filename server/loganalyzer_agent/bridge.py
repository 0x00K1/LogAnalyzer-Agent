"""Plugin manifest generation and local bridge management.

Module-level constants are derived from environment variables at import time
and can be overridden in tests via::

    import loganalyzer_agent.bridge as bridge_module
    monkeypatch.setattr(bridge_module, "LOCAL_AGENT_ENABLED", True)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
from typing import Any, Dict, Optional
from urllib.parse import urlencode, urlparse

import httpx

from .config import (
    AGENT_KEY,
    AGENT_VERSION,
    DESKTOP_PATH_CONNECTION_RESPONSE,
    LOGANALYZER_BRIDGE_ACCESS_TTL_SECONDS,
    LOGANALYZER_BRIDGE_SESSION_TTL_SECONDS,
    LOGANALYZER_LOCAL_AGENT_ENABLED,
    LOGANALYZER_LOCAL_BRIDGE_ENDPOINT,
    LOGANALYZER_LOCAL_BRIDGE_MIN_VERSION,
    LOGANALYZER_LOCAL_PLUGIN_ID,
    LOGANALYZER_LOCAL_SYNC_WAIT_SECONDS,
    LOGANALYZER_PLUGIN_BASE_URL,
    LOGANALYZER_PLUGIN_SIGNING_KEY,
)
from . import state as _state
from .utils import _expires_in, _sanitize_arch, _sanitize_os, _now_iso, _utc_epoch

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Module-level constants (patchable for testing)
# ---------------------------------------------------------------------------

LOCAL_AGENT_ENABLED: bool = bool(LOGANALYZER_LOCAL_AGENT_ENABLED)
LOCAL_BRIDGE_DEFAULT_ENDPOINT: str = (
    str(LOGANALYZER_LOCAL_BRIDGE_ENDPOINT).strip() or "http://127.0.0.1:8727"
)
LOCAL_BRIDGE_MIN_VERSION: str = (
    str(LOGANALYZER_LOCAL_BRIDGE_MIN_VERSION).strip() or "0.1.0"
)
LOCAL_PLUGIN_ID: str = (
    str(LOGANALYZER_LOCAL_PLUGIN_ID).strip() or "loganalyzer-plugin"
)
PLUGIN_MANIFEST_SIGNING_KEY: str = (
    str(LOGANALYZER_PLUGIN_SIGNING_KEY).strip() or AGENT_KEY
)
PLUGIN_BASE_URL: str = (
    str(LOGANALYZER_PLUGIN_BASE_URL).strip()
    or "https://downloads.aegismesh.local/loganalyzer"
)
BRIDGE_SESSION_TTL_SECONDS: int = max(60, int(LOGANALYZER_BRIDGE_SESSION_TTL_SECONDS))
BRIDGE_ACCESS_TOKEN_TTL_SECONDS: int = max(60, int(LOGANALYZER_BRIDGE_ACCESS_TTL_SECONDS))
LOCAL_BRIDGE_SYNC_WAIT_SECONDS: int = max(2, int(LOGANALYZER_LOCAL_SYNC_WAIT_SECONDS))


# ---------------------------------------------------------------------------
# Plugin artifact helpers
# ---------------------------------------------------------------------------


def _plugin_file_for_platform(os_name: str, arch: str) -> str:
    if os_name == "windows":
        return f"{LOCAL_PLUGIN_ID}-{os_name}-{arch}.zip"
    return f"{LOCAL_PLUGIN_ID}-{os_name}-{arch}.tar.gz"


def _build_plugin_artifact_bytes(
    plugin_id: str,
    os_name: str,
    arch: str,
    version: str,
) -> bytes:
    """Return a deterministic dev-placeholder artifact payload."""
    artifact_payload = {
        "plugin_id": plugin_id,
        "os": os_name,
        "arch": arch,
        "version": version,
        "provider": "LogAnalyzer Agent",
        "artifact_type": "dev-placeholder",
    }
    return json.dumps(artifact_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _build_plugin_manifest(
    os_name: str,
    arch: str,
    plugin_id: str = "",
    base_url: Optional[str] = None,
) -> Dict[str, Any]:
    """Build and HMAC-sign a plugin installation manifest."""
    resolved_plugin_id = plugin_id or LOCAL_PLUGIN_ID
    normalized_os = _sanitize_os(os_name)
    normalized_arch = _sanitize_arch(arch)
    version = AGENT_VERSION
    resolved_base_url = (
        str(base_url or "").strip().rstrip("/") or PLUGIN_BASE_URL.rstrip("/")
    )
    artifact_query = urlencode(
        {
            "plugin_id": resolved_plugin_id,
            "os_name": normalized_os,
            "arch": normalized_arch,
            "version": version,
        }
    )
    plugin_url = f"{resolved_base_url}/local-agent/plugin/artifact?{artifact_query}"
    artifact_bytes = _build_plugin_artifact_bytes(
        plugin_id=resolved_plugin_id,
        os_name=normalized_os,
        arch=normalized_arch,
        version=version,
    )
    artifact_sha = hashlib.sha256(artifact_bytes).hexdigest()
    manifest = {
        "plugin_id": resolved_plugin_id,
        "version": version,
        "os": normalized_os,
        "arch": normalized_arch,
        "url": plugin_url,
        "size": len(artifact_bytes),
        "sha256": artifact_sha,
        "signing_key_id": "loganalyzer-plugin-hmac",
        "required_privileges": ["READ_LOCAL_FILES"],
        "generated_at": _now_iso(),
    }
    signature_payload = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    signature = hmac.new(
        PLUGIN_MANIFEST_SIGNING_KEY.encode("utf-8"),
        signature_payload.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    manifest["signature"] = base64.urlsafe_b64encode(signature).decode("ascii")
    return manifest


def _build_plugin_requirements(
    os_name: str,
    arch: str,
    base_url: Optional[str] = None,
) -> Dict[str, Any]:
    manifest = _build_plugin_manifest(
        os_name=os_name,
        arch=arch,
        plugin_id=LOCAL_PLUGIN_ID,
        base_url=base_url,
    )
    return {
        "required": True,
        "plugin_id": LOCAL_PLUGIN_ID,
        "manifest": manifest,
    }


# ---------------------------------------------------------------------------
# Bridge state helpers
# ---------------------------------------------------------------------------


def _resolve_connection_endpoint(user_endpoint: Any) -> str:
    value = str(user_endpoint or "").strip()
    if not value:
        return LOCAL_BRIDGE_DEFAULT_ENDPOINT
    return value.rstrip("/")


def _normalize_user_endpoint(user_endpoint: Any) -> str:
    value = str(user_endpoint or "").strip()
    return value.rstrip("/")


def _resolve_bridge_state(user_id: str) -> str:
    """Return 'ready' if a valid local bridge exists for *user_id*, else 'unavailable'."""
    conn_state = _state.user_connections.get(user_id, {})
    local_bridge = conn_state.get("local_bridge")
    if not isinstance(local_bridge, dict):
        local_bridge = {}
    for token, identity in list(_state.bridge_access_tokens.items()):
        if str(identity.get("user_id", "")) != user_id:
            continue
        if int(identity.get("expires_at", 0)) < _utc_epoch():
            _state.bridge_access_tokens.pop(token, None)
            continue
        return "ready"
    if local_bridge.get("healthy"):
        local_bridge["healthy"] = False
        local_bridge["last_error"] = "bridge token expired or was rejected"
        local_bridge["last_seen"] = _now_iso()
        conn_state["local_bridge"] = local_bridge
        conn_state["last_activity"] = _now_iso()
        _state.user_connections[user_id] = conn_state
    return "unavailable"


def _bridge_identity_from_token(token: str) -> Optional[Dict[str, Any]]:
    """Validate a bridge access token and refresh active bridge sessions."""
    if not token:
        return None
    identity = _state.bridge_access_tokens.get(token)
    if not identity:
        return None
    if int(identity.get("expires_at", 0)) < _utc_epoch():
        _state.bridge_access_tokens.pop(token, None)
        user_id = str(identity.get("user_id", ""))
        if user_id and _resolve_bridge_state(user_id) != "ready":
            conn_state = _state.user_connections.get(user_id, {})
            local_bridge = conn_state.get("local_bridge")
            if isinstance(local_bridge, dict):
                local_bridge["healthy"] = False
                local_bridge["last_error"] = "bridge token expired or was rejected"
                local_bridge["last_seen"] = _now_iso()
                conn_state["local_bridge"] = local_bridge
                conn_state["last_activity"] = _now_iso()
                _state.user_connections[user_id] = conn_state
        return None
    now_iso = _now_iso()
    identity["expires_at"] = _expires_in(BRIDGE_ACCESS_TOKEN_TTL_SECONDS)
    identity["last_seen"] = now_iso
    _state.bridge_access_tokens[token] = identity
    user_id = str(identity.get("user_id", ""))
    if user_id:
        conn_state = _state.user_connections.get(user_id, {})
        local_bridge = conn_state.get("local_bridge")
        if not isinstance(local_bridge, dict):
            local_bridge = {}
        local_bridge["healthy"] = True
        local_bridge["endpoint"] = identity.get("endpoint", local_bridge.get("endpoint", ""))
        local_bridge["bridge_version"] = identity.get(
            "bridge_version",
            local_bridge.get("bridge_version", ""),
        )
        local_bridge["capabilities"] = identity.get(
            "capabilities",
            local_bridge.get("capabilities", []),
        )
        local_bridge["allowed_roots"] = identity.get(
            "allowed_roots",
            local_bridge.get("allowed_roots", []),
        )
        local_bridge["last_seen"] = now_iso
        local_bridge.pop("last_error", None)
        conn_state["local_bridge"] = local_bridge
        conn_state["last_activity"] = now_iso
        _state.user_connections[user_id] = conn_state
    return identity


# ---------------------------------------------------------------------------
# Desktop connection event delivery
# ---------------------------------------------------------------------------


async def _post_desktop_connection_event(
    user_endpoint: Any,
    payload: Dict[str, Any],
) -> None:
    """Fire-and-forget: POST *payload* to the desktop HTTP server connection endpoint."""
    raw_endpoint = _normalize_user_endpoint(user_endpoint)
    if not raw_endpoint:
        return
    base = raw_endpoint
    candidates: list[str] = [base]
    try:
        parsed = urlparse(base)
        if parsed.hostname == "host.docker.internal":
            candidates.append(base.replace("host.docker.internal", "localhost"))
            candidates.append(base.replace("host.docker.internal", "127.0.0.1"))
    except Exception:
        pass

    sent = False
    async with httpx.AsyncClient(timeout=5.0) as client:
        for candidate in list(dict.fromkeys(candidates)):
            try:
                await client.post(
                    f"{candidate}{DESKTOP_PATH_CONNECTION_RESPONSE}",
                    json=payload,
                )
                sent = True
                break
            except Exception:
                continue
    if not sent:
        logger.warning(
            "Unable to send desktop connection event for status=%s",
            payload.get("status"),
        )
