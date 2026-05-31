"""Tests for LogAnalyzer local bridge behavior."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, Optional

import pytest
from fastapi.testclient import TestClient

from loganalyzer_local_bridge import main as bridge_main
from loganalyzer_local_bridge import state as bridge_state


class _FakeResponse:
    def __init__(self, payload: Dict[str, Any], status_code: int = 200):
        self._payload = payload
        self.status_code = status_code

    def json(self) -> Dict[str, Any]:
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    startup_handlers = list(bridge_main.app.router.on_startup)
    shutdown_handlers = list(bridge_main.app.router.on_shutdown)
    bridge_main.app.router.on_startup.clear()
    bridge_main.app.router.on_shutdown.clear()

    monkeypatch.setattr(bridge_main, "DB_PATH", tmp_path / "bridge.sqlite")
    monkeypatch.setattr(bridge_main, "PLUGIN_ROOT", tmp_path / "plugins")

    bridge_main._init_db()
    bridge_main.state["server_base_url"] = ""
    bridge_main.state["bridge_access_token"] = ""
    bridge_main.state["user_id"] = ""
    bridge_main.state["user_endpoint"] = ""
    bridge_main.state["auth_key"] = ""
    bridge_main.state["last_poll_at"] = None
    bridge_main.state["allowed_roots"] = []
    bridge_main.state["remote_enabled"] = True
    bridge_main.state["collection_enabled"] = False
    bridge_main.state["last_collection_at"] = None
    bridge_main.state["last_schedule_tick_at"] = None
    bridge_main._ensure_local_api_token()

    # Reset per-session alert dedup and rate-limit state so tests are isolated.
    bridge_state._alert_groups.clear()
    bridge_state._rate_limit_window.clear()

    with TestClient(bridge_main.app) as test_client:
        yield test_client

    bridge_main.app.router.on_startup[:] = startup_handlers
    bridge_main.app.router.on_shutdown[:] = shutdown_handlers


def test_health_endpoint_structure(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["agent_id"] == "loganalyzer-001"
    assert "bridge" in data
    assert "plugin" in data
    assert "security" in data
    assert "collectors" in data
    assert {"total_sources", "enabled_sources", "active_sources", "sources"} <= set(data["collectors"].keys())


def test_seed_collector_sources_backfills_security_export_full_scan(client: TestClient) -> None:
    bridge_main._seed_collector_sources()
    with sqlite3.connect(bridge_main.DB_PATH) as conn:
        row = conn.execute(
            "SELECT config_json FROM collector_sources WHERE source_id = ?",
            ("windows-file-security-export",),
        ).fetchone()
    assert row is not None
    config = json.loads(row[0]) if row[0] else {}
    assert config.get("full_scan_on_change") is True


@pytest.mark.asyncio
async def test_path_allowlist_enforcement(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bridge_main, "DB_PATH", tmp_path / "bridge.sqlite")
    bridge_main._init_db()

    allowed_root = tmp_path / "allowed"
    outside_root = tmp_path / "outside"
    allowed_root.mkdir(parents=True, exist_ok=True)
    outside_root.mkdir(parents=True, exist_ok=True)

    allowed_file = allowed_root / "app.log"
    outside_file = outside_root / "bad.log"
    allowed_file.write_text(
        (
            "2026-02-27T01:00:00 ERROR failed password for invalid user root from 10.0.0.1\n"
            "2026-02-27T01:00:10 WARNING permission denied for /etc/shadow\n"
            "2026-02-27T01:00:20 INFO ok\n"
        ),
        encoding="utf-8",
    )
    outside_file.write_text("ERROR blocked\n", encoding="utf-8")

    bridge_main.state["allowed_roots"] = [str(allowed_root.resolve())]

    ok_job = {
        "operation": "analyze_logs",
        "parameters": {"log_path": str(allowed_file), "encoding": "utf-8", "max_lines": 100},
    }
    ok_result = await bridge_main._process_job(ok_job)
    assert ok_result["status"] == "completed"
    assert ok_result["result"]["processed"] is True
    assert ok_result["result"]["pattern_counts"]["auth_failures"] >= 1
    assert ok_result["result"]["pattern_counts"]["access_violations"] >= 1
    assert ok_result["result"]["risk_score"] > 0
    assert len(ok_result["result"]["suspicious_events"]) >= 1
    assert len(ok_result["result"]["top_signatures"]) >= 1
    assert "start" in ok_result["result"]["timeline"]
    assert "end" in ok_result["result"]["timeline"]

    blocked_job = {
        "operation": "analyze_logs",
        "parameters": {"log_path": str(outside_file), "encoding": "utf-8", "max_lines": 100},
    }
    blocked_result = await bridge_main._process_job(blocked_job)
    assert blocked_result["status"] == "failed"
    assert blocked_result["result"]["error_code"] == "PATH_OUTSIDE_ALLOWED_ROOTS"


@pytest.mark.asyncio
async def test_plugin_install_success_and_signature_failure(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def _noop_event(_: Dict[str, Any]) -> None:
        return None

    monkeypatch.setattr(bridge_main, "_post_desktop_event", _noop_event)

    manifest = {
        "plugin": {
            "plugin_id": "loganalyzer-plugin",
            "version": "1.0.0",
            "url": "http://mock/plugin.bin",
            "sha256": "abc",
            "signature": "sig",
        }
    }

    class _ManifestClient:
        def __init__(self, *_, **__):
            pass

        async def __aenter__(self) -> "_ManifestClient":
            return self

        async def __aexit__(self, _exc_type, exc, _tb) -> Optional[bool]:
            return None

        async def get(self, url: str, **kwargs: Any) -> _FakeResponse:
            _ = url, kwargs
            return _FakeResponse(manifest)

    monkeypatch.setattr(bridge_main.httpx, "AsyncClient", _ManifestClient)

    monkeypatch.setattr(bridge_main, "_manifest_signature_valid", lambda _: False)
    failed = client.post(
        "/plugins/install",
        json={
            "server_base_url": "http://mock",
            "plugin_id": "loganalyzer-plugin",
            "os": "windows",
            "arch": "amd64",
        },
    )
    assert failed.status_code == 200
    assert failed.json()["status"] == "error"

    monkeypatch.setattr(bridge_main, "_manifest_signature_valid", lambda _: True)

    async def _fake_install(_: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "plugin_id": "loganalyzer-plugin",
            "version": "1.0.0",
            "state": "installed",
            "path": "C:/tmp/plugin.bin",
        }

    monkeypatch.setattr(bridge_main, "_download_and_install_plugin", _fake_install)

    ok = client.post(
        "/plugins/install",
        json={
            "server_base_url": "http://mock",
            "plugin_id": "loganalyzer-plugin",
            "os": "windows",
            "arch": "amd64",
        },
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "installed"


def test_bridge_session_apply_register_flow(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    class _RegisterClient:
        def __init__(self, *_, **__):
            pass

        async def __aenter__(self) -> "_RegisterClient":
            return self

        async def __aexit__(self, _exc_type, exc, _tb) -> Optional[bool]:
            return None

        async def post(self, url: str, **kwargs: Any) -> _FakeResponse:
            _ = url, kwargs
            return _FakeResponse({"status": "registered", "bridge_access_token": "brg-test-token"})

    monkeypatch.setattr(bridge_main.httpx, "AsyncClient", _RegisterClient)

    response = client.post(
        "/bridge/session/apply",
        json={
            "server_base_url": "http://server.local",
            "bridge_session_token": "brs-token",
            "user_id": "42",
            "user_endpoint": "http://localhost:8080",
            "allowed_roots": ["/var/log"],
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "connected"

    with sqlite3.connect(bridge_main.DB_PATH) as conn:
        row = conn.execute("SELECT user_id, server_base_url, bridge_access_token, allowed_roots FROM bridge_session").fetchone()

    assert row is not None
    assert row[0] == "user_42"
    assert row[1] == "http://server.local"
    assert row[2] == "brg-test-token"
    stored_roots = json.loads(row[3])
    assert isinstance(stored_roots, list)


@pytest.mark.asyncio
async def test_poll_loop_executes_analyze_logs_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log_root = tmp_path / "logs"
    log_root.mkdir(parents=True, exist_ok=True)
    log_file = log_root / "app.log"
    log_file.write_text(
        (
            "2026-02-27T01:00:00 ERROR failed password for invalid user admin from 10.0.0.5\n"
            "2026-02-27T01:00:10 INFO start\n"
        ),
        encoding="utf-8",
    )

    bridge_main.state["server_base_url"] = "http://server.local"
    bridge_main.state["bridge_access_token"] = "brg-token"
    bridge_main.state["allowed_roots"] = [str(log_root.resolve())]
    bridge_main.state["remote_enabled"] = True

    calls: Dict[str, Any] = {"result_payload": None, "next_calls": 0}

    class _PollClient:
        def __init__(self, *_, **__):
            pass

        async def __aenter__(self) -> "_PollClient":
            return self

        async def __aexit__(self, _exc_type, exc, _tb) -> Optional[bool]:
            return None

        async def post(self, url: str, **kwargs: Any) -> _FakeResponse:
            if url.endswith("/local-agent/jobs/next"):
                calls["next_calls"] += 1
                return _FakeResponse(
                    {
                        "status": "job",
                        "job": {
                            "job_id": "job-1",
                            "operation": "analyze_logs",
                            "parameters": {
                                "log_path": str(log_file),
                                "max_lines": 100,
                                "encoding": "utf-8",
                            },
                        },
                    }
                )
            if url.endswith("/local-agent/jobs/job-1/heartbeat"):
                return _FakeResponse({"status": "ok"})
            if url.endswith("/local-agent/jobs/job-1/result"):
                calls["result_payload"] = kwargs.get("json")
                raise asyncio.CancelledError()
            return _FakeResponse({"status": "ok"})

    monkeypatch.setattr(bridge_main.httpx, "AsyncClient", _PollClient)

    with pytest.raises(asyncio.CancelledError):
        await bridge_main._poll_jobs_forever()

    result_payload = calls["result_payload"]
    assert result_payload is not None
    assert result_payload["status"] == "completed"
    assert result_payload["result"]["execution_path"] == "local_bridge"
    assert result_payload["result"]["analyzed_lines"] == 2
    assert result_payload["result"]["pattern_counts"]["auth_failures"] >= 1
    assert result_payload["result"]["risk_score"] > 0


@pytest.mark.asyncio
async def test_poll_loop_clears_rejected_bridge_session(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bridge_main.state["server_base_url"] = "http://server.local"
    bridge_main.state["bridge_access_token"] = "expired-token"
    bridge_main.state["user_id"] = "user_42"
    bridge_main.state["remote_enabled"] = True
    bridge_main._save_bridge_session()

    class _RejectedClient:
        def __init__(self, *_, **__):
            pass

        async def __aenter__(self) -> "_RejectedClient":
            return self

        async def __aexit__(self, _exc_type, exc, _tb) -> Optional[bool]:
            return None

        async def post(self, url: str, **kwargs: Any) -> _FakeResponse:
            if url.endswith("/local-agent/jobs/next"):
                return _FakeResponse(
                    {
                        "status": "rejected",
                        "message": "Invalid or expired bridge token",
                    }
                )
            return _FakeResponse({"status": "ok"})

    async def _cancel_sleep(_seconds: float) -> None:
        raise asyncio.CancelledError()

    monkeypatch.setattr(bridge_main.httpx, "AsyncClient", _RejectedClient)
    monkeypatch.setattr(bridge_main.asyncio, "sleep", _cancel_sleep)

    with pytest.raises(asyncio.CancelledError):
        await bridge_main._poll_jobs_forever()

    assert bridge_main.state["server_base_url"] == ""
    assert bridge_main.state["bridge_access_token"] == ""
    assert bridge_main.state["user_id"] == ""
    with sqlite3.connect(bridge_main.DB_PATH) as conn:
        row = conn.execute("SELECT COUNT(*) FROM bridge_session").fetchone()
    assert row[0] == 0


@pytest.mark.asyncio
async def test_unsupported_operation_returns_failed_result() -> None:
    outcome = await bridge_main._process_job({"operation": "simulate_only", "parameters": {}})
    assert outcome["status"] == "failed"
    assert outcome["result"]["processed"] is False
    assert outcome["result"]["error_code"] == "UNSUPPORTED_OPERATION"


@pytest.mark.asyncio
async def test_process_job_search_patterns_returns_matches() -> None:
    outcome = await bridge_main._process_job(
        {
            "operation": "search_patterns",
            "parameters": {
                "pattern": "failed password",
                "pattern_mode": "text",
                "case_sensitive": False,
                "content": "ERROR failed password for invalid user root\nINFO ok",
            },
        }
    )
    assert outcome["status"] == "completed"
    result = outcome["result"]
    assert result["processed"] is True
    assert result["matched_lines"] == 1
    assert len(result["matches"]) == 1
    assert result["pattern"] == "failed password"


def test_local_only_bridge_session_apply_skips_remote_registration(client: TestClient) -> None:
    bridge_main.state["remote_enabled"] = False
    response = client.post(
        "/bridge/session/apply",
        json={
            "user_id": "42",
            "user_endpoint": "http://localhost:8080",
            "allowed_roots": ["/var/log"],
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "connected"
    assert body["mode"] == "local_only"


def test_search_endpoint_requires_local_token(client: TestClient) -> None:
    response = client.post("/search", json={"pattern": "failed", "content": "failed login"})
    assert response.status_code == 401


def test_search_endpoint_with_token(client: TestClient) -> None:
    token = bridge_main.state["local_api_token"]
    response = client.post(
        "/search",
        headers={"Authorization": f"Bearer {token}"},
        json={"pattern": "failed", "pattern_mode": "text", "content": "ERROR failed login\nINFO ok"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "completed"
    assert body["matched_lines"] == 1
    assert body["analysis"]["risk_score"] > 0


def test_alerts_test_routes_to_notifications_without_auth_key(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []

    async def fake_post(path: str, payload: Dict[str, Any], timeout_seconds: float = 5.0) -> bool:
        _ = payload, timeout_seconds
        calls.append(path)
        return True

    monkeypatch.setattr(bridge_main, "_post_desktop_path", fake_post)
    monkeypatch.setattr(bridge_main, "_desktop_user_alive", lambda: asyncio.sleep(0, result=True))

    token = bridge_main.state["local_api_token"]
    response = client.post("/alerts/test", headers={"Authorization": f"Bearer {token}"}, json={"risk_score": 95})
    assert response.status_code == 200
    assert "/agent/notifications" in calls
    assert "/agent/alerts" not in calls


def test_alerts_test_routes_to_alerts_with_auth_context(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bridge_main.state["auth_key"] = "auth-xyz"
    bridge_main.state["user_id"] = "user_42"
    bridge_main.state["user_endpoint"] = "http://localhost:8080"
    calls: list[str] = []

    async def fake_post(path: str, payload: Dict[str, Any], timeout_seconds: float = 5.0) -> bool:
        _ = payload, timeout_seconds
        calls.append(path)
        return True

    monkeypatch.setattr(bridge_main, "_post_desktop_path", fake_post)
    monkeypatch.setattr(bridge_main, "_desktop_user_alive", lambda: asyncio.sleep(0, result=True))

    token = bridge_main.state["local_api_token"]
    response = client.post("/alerts/test", headers={"Authorization": f"Bearer {token}"}, json={"risk_score": 95})
    assert response.status_code == 200
    assert "/agent/notifications" in calls
    assert "/agent/alerts" in calls


def test_notification_success_also_routes_to_alert_when_auth_context_exists(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bridge_main.state["auth_key"] = "auth-xyz"
    bridge_main.state["user_id"] = "user_42"
    bridge_main.state["user_endpoint"] = "http://localhost:8080"
    bridge_main._save_alert_channels({"notifications_enabled": True, "alerts_enabled": False})

    calls: list[str] = []

    async def fake_post(path: str, payload: Dict[str, Any], timeout_seconds: float = 5.0) -> bool:
        _ = payload, timeout_seconds
        calls.append(path)
        return True

    monkeypatch.setattr(bridge_main, "_post_desktop_path", fake_post)
    monkeypatch.setattr(bridge_main, "_desktop_user_alive", lambda: asyncio.sleep(0, result=True))

    token = bridge_main.state["local_api_token"]
    response = client.post("/alerts/test", headers={"Authorization": f"Bearer {token}"}, json={"risk_score": 95})
    assert response.status_code == 200
    assert "/agent/notifications" in calls
    assert "/agent/alerts" in calls


def test_search_auth_failure_burst_dispatches_even_below_global_threshold(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bridge_main.state["auth_key"] = "auth-xyz"
    bridge_main.state["user_id"] = "user_42"
    bridge_main.state["user_endpoint"] = "http://localhost:8080"

    calls: list[str] = []

    async def fake_post(path: str, payload: Dict[str, Any], timeout_seconds: float = 5.0) -> bool:
        _ = payload, timeout_seconds
        calls.append(path)
        return True

    monkeypatch.setattr(bridge_main, "_post_desktop_path", fake_post)
    monkeypatch.setattr(bridge_main, "_desktop_user_alive", lambda: asyncio.sleep(0, result=True))

    token = bridge_main.state["local_api_token"]
    content = "\n".join(
        [
            "[2026-03-15T00:00:00] [Information] [Id:4625] [Microsoft-Windows-Security-Auditing] An account failed to log on"
            for _ in range(10)
        ]
    )
    response = client.post(
        "/search",
        headers={"Authorization": f"Bearer {token}"},
        json={"pattern": "4625", "pattern_mode": "text", "content": content},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["analysis"]["risk_score"] < 70
    assert body["analysis"]["pattern_counts"]["auth_failures"] >= 5
    assert "/agent/notifications" in calls
    assert "/agent/alerts" in calls


@pytest.mark.asyncio
async def test_dispatch_prefers_auth_failures_as_primary_category(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bridge_main.state["auth_key"] = "auth-xyz"
    bridge_main.state["user_id"] = "user_42"
    bridge_main.state["user_endpoint"] = "http://localhost:8080"

    captured_alert_payload: Dict[str, Any] = {}

    async def fake_post(path: str, payload: Dict[str, Any], timeout_seconds: float = 5.0) -> bool:
        _ = timeout_seconds
        if path == "/agent/alerts":
            captured_alert_payload.update(payload)
        return True

    monkeypatch.setattr(bridge_main, "_post_desktop_path", fake_post)
    monkeypatch.setattr(bridge_main, "_desktop_user_alive", lambda: asyncio.sleep(0, result=True))

    analysis = {
        "risk_score": 100.0,
        "risk_level": "high",
        "pattern_counts": {
            "access_violations": 20,
            "auth_failures": 6,
        },
        "severity_counts": {"critical": 0, "error": 0, "warning": 0, "info": 50, "debug": 0, "unknown": 0},
        "sample_matches": ["[Id:4625] An account failed to log on"],
        "top_signatures": [{"signature": "an account failed to log on", "count": 6}],
    }
    context = {
        "source": "windows-file-security-export",
        "subject": "C:/Users/Kun/logs/security.log",
        "source_type": "file",
        "config": {"path": "C:/Users/Kun/logs/security.log", "encoding": "utf-8"},
    }

    await bridge_main._dispatch_alert_from_analysis(analysis, context)

    assert captured_alert_payload
    assert "(auth_failures)" in str(captured_alert_payload.get("title", ""))
