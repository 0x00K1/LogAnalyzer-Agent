"""Desktop event posting and user-status helpers."""

from __future__ import annotations

from typing import Any, Dict, List
from urllib.parse import urlparse

import httpx

from .config import AGENT_ID, ALERT_USER_STATUS_CHECK
from .state import state
from .utils import _now_iso


def _desktop_candidates(user_endpoint: str) -> List[str]:
    candidates = [user_endpoint.rstrip("/")]
    try:
        parsed = urlparse(user_endpoint)
        host = (parsed.hostname or "").strip().lower()
        if host == "host.docker.internal":
            candidates.append(
                user_endpoint.replace("host.docker.internal", "localhost").rstrip("/")
            )
            candidates.append(
                user_endpoint.replace("host.docker.internal", "127.0.0.1").rstrip("/")
            )
        elif host == "localhost":
            candidates.append(user_endpoint.replace("localhost", "127.0.0.1").rstrip("/"))
        elif host == "127.0.0.1":
            candidates.append(user_endpoint.replace("127.0.0.1", "localhost").rstrip("/"))
    except Exception:
        pass
    return list(dict.fromkeys(candidates))


async def _post_desktop_path(
    path: str,
    payload: Dict[str, Any],
    timeout_seconds: float = 5.0,
) -> bool:
    user_endpoint = str(state.get("user_endpoint") or "").strip()
    if not user_endpoint:
        return False
    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        for base in _desktop_candidates(user_endpoint):
            try:
                response = await client.post(f"{base}{path}", json=payload)
                if 200 <= response.status_code < 300:
                    return True
            except Exception:
                continue
    return False


async def _post_desktop_event(payload: Dict[str, Any]) -> None:
    await _post_desktop_path("/agent/connection/response", payload)


async def _desktop_user_alive() -> bool:
    if not ALERT_USER_STATUS_CHECK:
        return True
    auth_key = str(state.get("auth_key") or "").strip()
    user_id = str(state.get("user_id") or "").strip()
    user_endpoint = str(state.get("user_endpoint") or "").strip()
    if not auth_key or not user_id or not user_endpoint:
        return True
    payload = {
        "user_id": user_id,
        "user_endpoint": user_endpoint,
        "auth_key": auth_key,
        "agent_id": AGENT_ID,
        "timestamp": _now_iso(),
        "check_type": "alive_status",
    }
    async with httpx.AsyncClient(timeout=5.0) as client:
        for base in _desktop_candidates(user_endpoint):
            try:
                response = await client.post(f"{base}/agent/user/status", json=payload)
                if response.status_code != 200:
                    continue
                body = response.json()
                return bool(body.get("user_alive", False))
            except Exception:
                continue
    return True
