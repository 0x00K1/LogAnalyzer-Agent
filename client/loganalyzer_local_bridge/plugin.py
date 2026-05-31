"""Plugin download, installation, and PLUGIN_ROOT management.

``PLUGIN_ROOT`` is resolved lazily at call time through the main module so
that ``monkeypatch.setattr(bridge_main, "PLUGIN_ROOT", tmp_path / "plugins")``
in tests is reflected by ``_download_and_install_plugin``.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path
from typing import Any, Dict
from urllib.parse import urlparse

import httpx

from .config import PLUGIN_ID
from .config import PLUGIN_ROOT as _CONFIG_PLUGIN_ROOT
from .database import _set_plugin_state
from .security import _file_sha256


def _plugin_root() -> Path:
    """Return the current PLUGIN_ROOT, honouring any monkeypatch on bridge_main."""
    m = sys.modules.get("loganalyzer_local_bridge.main")
    return Path(getattr(m, "PLUGIN_ROOT", _CONFIG_PLUGIN_ROOT)) if m is not None else _CONFIG_PLUGIN_ROOT


async def _download_and_install_plugin(manifest: Dict[str, Any]) -> Dict[str, Any]:
    plugin_id = str(manifest.get("plugin_id", PLUGIN_ID))
    version = str(manifest.get("version", ""))
    url = str(manifest.get("url", ""))
    expected_sha = str(manifest.get("sha256", ""))
    if not url:
        raise RuntimeError("Plugin URL is missing from manifest")

    plugin_root = _plugin_root()
    plugin_root.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(delete=False) as tmp:
        tmp_path = Path(tmp.name)

    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(url)
            response.raise_for_status()
            tmp_path.write_bytes(response.content)

        actual_sha = _file_sha256(tmp_path)
        if expected_sha and expected_sha != actual_sha:
            raise RuntimeError("Plugin checksum mismatch")

        install_path = plugin_root / f"{plugin_id}-{version}"
        install_path.mkdir(parents=True, exist_ok=True)
        final_artifact = install_path / Path(urlparse(url).path).name
        tmp_path.replace(final_artifact)

        _set_plugin_state(
            plugin_id=plugin_id,
            version=version,
            plugin_state="installed",
            path=str(final_artifact),
            last_error=None,
        )
        return {
            "plugin_id": plugin_id,
            "version": version,
            "state": "installed",
            "path": str(final_artifact),
        }
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
