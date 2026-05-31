"""Security helpers: local API token validation and plugin signature checks."""

from __future__ import annotations

import base64
import hashlib
import hmac
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import Header, HTTPException

from .config import SIGNING_KEY
from .state import state


def _extract_local_token(
    authorization: Optional[str],
    x_local_token: Optional[str],
) -> str:
    bearer = str(authorization or "").strip()
    if bearer.lower().startswith("bearer "):
        return bearer[7:].strip()
    return str(x_local_token or "").strip()


def _require_local_api_token(
    authorization: Optional[str] = Header(default=None),
    x_local_token: Optional[str] = Header(default=None),
) -> None:
    expected = str(state.get("local_api_token") or "").strip()
    provided = _extract_local_token(authorization, x_local_token)
    if not expected:
        raise HTTPException(status_code=503, detail="Local API token is unavailable")
    if not provided or not hmac.compare_digest(expected, provided):
        raise HTTPException(status_code=401, detail="Invalid local API token")


def _manifest_signature_valid(plugin: Dict[str, Any]) -> bool:
    import json  # noqa: PLC0415

    signature = str(plugin.get("signature", ""))
    if not signature:
        return False
    payload = dict(plugin)
    payload.pop("signature", None)
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    digest = hmac.new(
        SIGNING_KEY.encode("utf-8"),
        serialized.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    expected = base64.urlsafe_b64encode(digest).decode("ascii")
    return hmac.compare_digest(expected, signature)


def _file_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(8192)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()
