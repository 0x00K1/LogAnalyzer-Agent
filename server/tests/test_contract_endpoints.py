"""Contract and behavior tests for LogAnalyzer HTTP endpoints."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Iterator
from urllib.parse import urlparse

import pytest
from fastapi.testclient import TestClient

import loganalyzer_agent.bridge as _bridge_module
import loganalyzer_agent.database as _db_module
import loganalyzer_agent.state as _state_module
import loganalyzer_agent.tasks as _tasks_module
from loganalyzer_agent import main as loganalyzer_main
from loganalyzer_agent.utils import _utc_epoch


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[TestClient]:
    """Build a test client without startup/shutdown side effects."""
    startup_handlers = list(loganalyzer_main.app.router.on_startup)
    shutdown_handlers = list(loganalyzer_main.app.router.on_shutdown)
    loganalyzer_main.app.router.on_startup.clear()
    loganalyzer_main.app.router.on_shutdown.clear()

    # Isolate in-memory runtime state between tests.
    loganalyzer_main.task_store.clear()
    loganalyzer_main.user_connections.clear()
    loganalyzer_main.local_bridge_jobs.clear()
    loganalyzer_main.bridge_sessions.clear()
    loganalyzer_main.bridge_access_tokens.clear()
    if hasattr(loganalyzer_main, "peer_agents"):
        loganalyzer_main.peer_agents.clear()
    loganalyzer_main.task_metrics["total_tasks"] = 0
    loganalyzer_main.task_metrics["successful_tasks"] = 0
    loganalyzer_main.task_metrics["failed_tasks"] = 0
    loganalyzer_main.task_metrics["log_records_processed"] = 0
    loganalyzer_main.task_metrics["total_exec_time_seconds"] = 0.0

    test_db_path = tmp_path / "loganalyzer_test.sqlite"
    monkeypatch.setattr(loganalyzer_main, "DB_PATH", str(test_db_path))
    monkeypatch.setattr(_db_module, "DB_PATH", str(test_db_path))
    loganalyzer_main._init_database()

    monkeypatch.setattr(loganalyzer_main, "LOCAL_AGENT_ENABLED", True)
    monkeypatch.setattr(_bridge_module, "LOCAL_AGENT_ENABLED", True)

    try:
        with TestClient(loganalyzer_main.app) as test_client:
            yield test_client
    finally:
        loganalyzer_main.app.router.on_startup[:] = startup_handlers
        loganalyzer_main.app.router.on_shutdown[:] = shutdown_handlers


def test_root_contract_fields(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert {"service", "version", "status", "agent_id", "capabilities", "features"} <= set(data.keys())


def test_health_contract_fields(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert {"status", "agent_id", "timestamp"} <= set(data.keys())


def test_detailed_health_contract_fields(client: TestClient) -> None:
    response = client.get("/health/detailed")
    assert response.status_code == 200
    data = response.json()
    assert {"status", "timestamp", "version", "agent_id", "components"} <= set(data.keys())


def test_health_is_open_for_healthcheck(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200


def test_info_requires_bearer(client: TestClient) -> None:
    response = client.get("/info")
    assert response.status_code == 401


def test_agent_integration_endpoint_shapes(client: TestClient) -> None:
    hb = client.post("/agents/loganalyzer-001/heartbeat")
    assert hb.status_code == 200
    hb_data = hb.json()
    assert {"agent_id", "status", "timestamp", "version"} <= set(hb_data.keys())

    metrics = client.post("/agents/loganalyzer-001/metrics", json={"metrics_data": {}})
    assert metrics.status_code == 200
    metrics_data = metrics.json()
    assert {"status", "agent_id", "timestamp", "processed"} <= set(metrics_data.keys())

    report = client.post("/agents/report-metrics/loganalyzer-001", json={"metrics_data": {}})
    assert report.status_code == 200
    report_data = report.json()
    assert {"status", "agent_id", "timestamp", "processed"} <= set(report_data.keys())


def test_connection_endpoints_contract(client: TestClient) -> None:
    req = client.post(
        "/connection/request",
        json={"user_id": "u1", "user_endpoint": "https://client.example"},
    )
    assert req.status_code == 200
    req_data = req.json()
    assert {"status", "message", "execution_modes_supported", "local_bridge", "plugin_requirements"} <= set(
        req_data.keys()
    )

    cfg = client.post(
        "/connection/configure",
        json={
            "user_id": "u1",
            "user_endpoint": "https://client.example",
            "execution_mode": "local_preferred",
            "local_bridge_endpoint": "http://127.0.0.1:8727",
            "registration": {
                "ok": True,
                "os": "windows",
                "arch": "amd64",
                "log_directory": "C:/logs",
                "analysis_interval": 15,
            },
        },
    )
    assert cfg.status_code == 200
    cfg_data = cfg.json()
    assert {"status", "message", "user_id", "registration_id"} <= set(cfg_data.keys())
    assert cfg_data["execution_mode_active"] == "local_preferred"
    assert "bridge_session_token" in cfg_data

    status_resp = client.get("/connection/status/u1")
    assert status_resp.status_code == 200
    status_data = status_resp.json()
    assert {"status", "user_id", "execution_mode", "local_bridge"} <= set(status_data.keys())

    notify = client.post(
        "/connection/notify",
        json={"agent_id": "other-agent", "agent_endpoint": "https://other.example", "agent_info": {"test": True}},
    )
    assert notify.status_code == 200
    notify_data = notify.json()
    assert {"status", "message"} <= set(notify_data.keys())

    disconnect = client.post("/connection/disconnect", json={"user_id": "u1", "reason": "test"})
    assert disconnect.status_code == 200
    disconnect_data = disconnect.json()
    assert "status" in disconnect_data


def test_tasks_info_and_task_endpoints_contract(client: TestClient) -> None:
    tasks_info = client.get("/tasks/info")
    assert tasks_info.status_code == 200
    tasks_data = tasks_info.json()
    assert {"agent_id", "available_tasks"} <= set(tasks_data.keys())
    assert "recommended_task_templates" in tasks_data
    operations = {task.get("operation") for task in tasks_data.get("available_tasks", [])}
    assert "search_patterns" in operations

    sync_task = client.post(
        "/task",
        json={
            "task_id": "task-sync-001",
            "operation": "health_check",
            "parameters": {"check_type": "quick"},
            "priority": "normal",
        },
    )
    assert sync_task.status_code == 200
    sync_data = sync_task.json()
    assert {"status", "task_id", "operation"} <= set(sync_data.keys())

    async_task = client.post(
        "/task",
        json={
            "task_id": "task-async-001",
            "operation": "health_check",
            "parameters": {"check_type": "quick"},
            "async": True,
        },
    )
    assert async_task.status_code == 202
    async_data = async_task.json()
    assert {"status", "task_id", "operation"} <= set(async_data.keys())
    assert async_data["status"] == "queued"
    assert "status_url" in async_data

    unknown_status = client.get("/task/status/non-existent-task")
    assert unknown_status.status_code == 200
    unknown_data = unknown_status.json()
    assert {"task_id", "status", "operation"} <= set(unknown_data.keys())


def test_search_patterns_returns_analysis_and_matches(client: TestClient) -> None:
    response = client.post(
        "/task",
        json={
            "task_id": "task-pattern-001",
            "operation": "search_patterns",
            "parameters": {
                "source": "auth.log",
                "pattern": "failed password",
                "pattern_mode": "text",
                "case_sensitive": False,
                "severity_threshold": "warning",
                "content": (
                    "2026-02-27T02:10:00 ERROR failed password for invalid user admin from 10.0.0.9\n"
                    "2026-02-27T02:10:05 INFO normal heartbeat\n"
                    "2026-02-27T02:10:10 ERROR FAILED PASSWORD retry by admin"
                ),
            },
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    result = data["result"]
    assert result["processed"] is True
    assert result["pattern"] == "failed password"
    assert result["pattern_mode"] == "text"
    assert result["searched_lines"] == 3
    assert result["matched_lines"] == 2
    assert len(result["matches"]) == 2
    assert result["risk_score"] > 0


def test_analyze_logs_returns_real_analysis_fields(client: TestClient) -> None:
    response = client.post(
        "/task",
        json={
            "task_id": "task-real-analysis-001",
            "operation": "analyze_logs",
            "parameters": {
                "source": "auth.log",
                "severity_threshold": "warning",
                "content": (
                    "2026-02-27T02:10:00 ERROR failed password for invalid user admin from 10.0.0.9\n"
                    "2026-02-27T02:10:05 WARNING permission denied for /etc/shadow\n"
                    "2026-02-27T02:10:10 ERROR unauthorized request from 10.0.0.9\n"
                    "2026-02-27T02:10:20 INFO normal heartbeat"
                ),
            },
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    result = data["result"]
    assert result["processed"] is True
    assert result["analyzed_lines"] == 4
    assert result["matched_lines"] >= 3
    assert result["pattern_counts"]["auth_failures"] >= 1
    assert result["pattern_counts"]["access_violations"] >= 1
    assert result["risk_score"] > 0
    assert result["risk_level"] in {"low", "medium", "high"}
    assert len(result["suspicious_events"]) >= 1
    assert len(result["top_signatures"]) >= 1
    assert "start" in result["timeline"]
    assert "end" in result["timeline"]


def test_dual_mode_task_legacy_payload(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_execute(task_id: str, operation: str, parameters: dict) -> dict:
        return {"analyzed_lines": 2, "source": parameters.get("source", "manual_input")}

    monkeypatch.setattr(_tasks_module, "_execute_operation", fake_execute)

    response = client.post(
        "/task",
        json={"data": {"source": "auth.log", "content": "ERROR failed login"}},
    )

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["operation"] == "analyze_logs"
    assert "processed_items" in data


def test_search_agents_optional_endpoint(client: TestClient) -> None:
    response = client.get("/search/agents", params={"query": "logs"})
    assert response.status_code == 200
    data = response.json()
    assert {"agents", "total_results", "query"} <= set(data.keys())
    assert data["query"] == "logs"


def test_local_agent_manifest_endpoint_contract(client: TestClient) -> None:
    response = client.get(
        "/local-agent/plugin/manifest",
        params={"os_name": "windows", "arch": "amd64", "plugin_id": "loganalyzer-plugin"},
    )
    assert response.status_code == 200
    data = response.json()
    assert {"status", "plugin", "required", "agent_id"} <= set(data.keys())
    plugin = data["plugin"]
    assert {"plugin_id", "version", "url", "sha256", "signature"} <= set(plugin.keys())


def test_local_agent_manifest_artifact_checksum_matches(client: TestClient) -> None:
    manifest_response = client.get(
        "/local-agent/plugin/manifest",
        params={"os_name": "linux", "arch": "amd64", "plugin_id": "loganalyzer-plugin"},
    )
    assert manifest_response.status_code == 200
    plugin = manifest_response.json()["plugin"]

    parsed = urlparse(plugin["url"])
    artifact_path = parsed.path
    if parsed.query:
        artifact_path = artifact_path + "?" + parsed.query

    artifact_response = client.get(artifact_path)
    assert artifact_response.status_code == 200
    content = artifact_response.content
    assert hashlib.sha256(content).hexdigest() == plugin["sha256"]
    assert len(content) == int(plugin["size"])


def test_local_preferred_bridge_required_fails_without_bridge(client: TestClient) -> None:
    response = client.post(
        "/task",
        json={
            "task_id": "task-local-required-1",
            "operation": "health_check",
            "execution_mode": "local_preferred",
            "bridge_required": True,
            "user_id": "42",
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "failed"
    assert data["error"]["code"] == "BRIDGE_UNAVAILABLE"


def test_local_bridge_job_flow(client: TestClient) -> None:
    cfg = client.post(
        "/connection/configure",
        json={
            "user_id": "42",
            "user_endpoint": "http://localhost:8080",
            "execution_mode": "local_preferred",
            "local_bridge_endpoint": "http://127.0.0.1:8727",
            "registration": {
                "ok": True,
                "os": "windows",
                "arch": "amd64",
                "log_directory": "C:/logs",
                "analysis_interval": 15,
                "local_allowed_roots": ["C:/logs"],
            },
        },
    )
    assert cfg.status_code == 200
    bridge_session_token = cfg.json().get("bridge_session_token")
    assert bridge_session_token

    reg = client.post(
        "/local-agent/register",
        json={
            "user_id": "42",
            "bridge_session_token": bridge_session_token,
            "bridge_endpoint": "http://127.0.0.1:8727",
            "bridge_version": "0.1.0",
            "os": "windows",
            "arch": "amd64",
            "capabilities": ["job_execution"],
        },
    )
    assert reg.status_code == 200
    reg_data = reg.json()
    assert reg_data["status"] == "registered"
    bridge_access_token = reg_data["bridge_access_token"]

    task_response = client.post(
        "/task",
        json={
            "task_id": "task-local-001",
            "operation": "analyze_logs",
            "parameters": {"source": "auth.log", "content": "ERROR x\nINFO y"},
            "execution_mode": "local_preferred",
            "async": True,
            "user_id": "42",
        },
    )
    assert task_response.status_code == 202

    next_job = client.post(
        "/local-agent/jobs/next",
        headers={"Authorization": f"Bearer {bridge_access_token}"},
        json={"bridge_id": "loganalyzer-local-bridge"},
    )
    assert next_job.status_code == 200
    next_job_data = next_job.json()
    assert next_job_data["status"] == "job"
    job = next_job_data["job"]

    hb = client.post(
        f"/local-agent/jobs/{job['job_id']}/heartbeat",
        headers={"Authorization": f"Bearer {bridge_access_token}"},
        json={"timestamp": "now"},
    )
    assert hb.status_code == 200
    assert hb.json()["status"] == "ok"

    submit = client.post(
        f"/local-agent/jobs/{job['job_id']}/result",
        headers={"Authorization": f"Bearer {bridge_access_token}"},
        json={
            "status": "completed",
            "result": {
                "source": "auth.log",
                "summary": "detected suspicious auth activity",
                "analyzed_lines": 2,
                "matched_lines": 1,
                "severity_threshold": "error",
                "severity_counts": {"error": 1, "info": 1},
                "pattern_counts": {"auth_failures": 1},
                "suspicious_events": [
                    {
                        "line": 1,
                        "severity": "error",
                        "categories": ["auth_failures"],
                        "text": "failed password for invalid user admin",
                    }
                ],
                "top_signatures": [{"signature": "failed password for invalid user", "count": 1}],
                "timeline": {
                    "start": "2026-02-27T02:10:00",
                    "end": "2026-02-27T02:10:05",
                    "duration_seconds": 5.0,
                },
                "risk_level": "medium",
                "risk_score": 46.5,
                "error_rate": 0.5,
            },
        },
    )
    assert submit.status_code == 200
    assert submit.json()["status"] == "received"

    status_response = client.get("/task/status/task-local-001")
    assert status_response.status_code == 200
    status_data = status_response.json()
    assert status_data["status"] == "completed"
    assert status_data["execution_path"] == "local_bridge"
    result = status_data["result"]
    assert result["processed"] is True
    assert result["pattern_counts"]["auth_failures"] == 1
    assert result["risk_level"] == "medium"
    assert len(result["top_signatures"]) == 1


def test_local_agent_jobs_next_refreshes_bridge_token(client: TestClient) -> None:
    cfg = client.post(
        "/connection/configure",
        json={
            "user_id": "43",
            "user_endpoint": "http://localhost:8080",
            "execution_mode": "local_preferred",
            "local_bridge_endpoint": "http://127.0.0.1:8727",
            "registration": {
                "ok": True,
                "os": "windows",
                "arch": "amd64",
                "log_directory": "C:/logs",
                "analysis_interval": 15,
                "local_allowed_roots": ["C:/logs"],
            },
        },
    )
    bridge_session_token = cfg.json().get("bridge_session_token")
    assert bridge_session_token

    reg = client.post(
        "/local-agent/register",
        json={
            "user_id": "43",
            "bridge_session_token": bridge_session_token,
            "bridge_endpoint": "http://127.0.0.1:8727",
            "bridge_version": "0.1.0",
            "os": "windows",
            "arch": "amd64",
            "capabilities": ["job_execution"],
        },
    )
    bridge_access_token = reg.json()["bridge_access_token"]
    old_expiry = _utc_epoch() + 1
    loganalyzer_main.bridge_access_tokens[bridge_access_token]["expires_at"] = old_expiry

    next_job = client.post(
        "/local-agent/jobs/next",
        headers={"Authorization": f"Bearer {bridge_access_token}"},
        json={"bridge_id": "loganalyzer-local-bridge"},
    )

    assert next_job.status_code == 200
    assert next_job.json()["status"] == "no_job"
    token_state = loganalyzer_main.bridge_access_tokens[bridge_access_token]
    assert token_state["expires_at"] > old_expiry
    assert token_state["bridge_id"] == "loganalyzer-local-bridge"
    local_bridge = loganalyzer_main.user_connections["user_43"]["local_bridge"]
    assert local_bridge["healthy"] is True
    assert local_bridge["last_seen"]


def test_local_bridge_register_recovers_from_missing_session_token_store(
    client: TestClient,
) -> None:
    cfg = client.post(
        "/connection/configure",
        json={
            "user_id": "42",
            "user_endpoint": "http://localhost:8080",
            "execution_mode": "local_preferred",
            "local_bridge_endpoint": "http://127.0.0.1:8727",
            "registration": {
                "os": "windows",
                "arch": "amd64",
                "log_directory": "C:/logs",
                "analysis_interval": 15,
                "local_allowed_roots": ["C:/logs"],
            },
        },
    )
    assert cfg.status_code == 200
    bridge_session_token = cfg.json().get("bridge_session_token")
    assert bridge_session_token

    # Simulate the agent process losing in-memory bridge_sessions while the
    # user connection itself is still active.
    loganalyzer_main.bridge_sessions.clear()

    reg = client.post(
        "/local-agent/register",
        json={
            "user_id": "42",
            "bridge_session_token": bridge_session_token,
            "bridge_endpoint": "http://127.0.0.1:8727",
            "bridge_version": "0.1.0",
            "os": "windows",
            "arch": "amd64",
            "capabilities": ["job_execution"],
        },
    )
    assert reg.status_code == 200
    reg_data = reg.json()
    assert reg_data["status"] == "registered"
    assert reg_data["recovered_session"] is True

    status = client.get("/connection/status/42")
    assert status.status_code == 200
    status_data = status.json()
    assert status_data["status"] == "connected"
    assert status_data["local_bridge"]["healthy"] is True


def test_connection_configure_rejects_missing_required_registration_fields(
    client: TestClient,
) -> None:
    response = client.post(
        "/connection/configure",
        json={
            "user_id": "42",
            "user_endpoint": "http://localhost:8080",
            "execution_mode": "local_preferred",
            "registration": {"os": "windows", "arch": "amd64"},
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "error"
    assert "registration.log_directory is required" in data["message"]


def test_connection_configure_reuses_existing_registration_for_bridge_rebind(
    client: TestClient,
) -> None:
    first = client.post(
        "/connection/configure",
        json={
            "user_id": "42",
            "user_endpoint": "http://localhost:8080",
            "execution_mode": "local_preferred",
            "local_bridge_endpoint": "http://127.0.0.1:8727",
            "registration": {
                "os": "windows",
                "arch": "amd64",
                "log_directory": "C:/logs",
                "analysis_interval": 15,
                "alert_threshold": 9,
            },
        },
    )
    assert first.status_code == 200
    assert first.json()["status"] == "connected"

    second = client.post(
        "/connection/configure",
        json={
            "user_id": "42",
            "user_endpoint": "http://localhost:8080",
            "execution_mode": "local_preferred",
            "local_bridge_endpoint": "http://127.0.0.1:8727",
            "registration": {
                "os": "windows",
                "arch": "amd64",
            },
        },
    )
    assert second.status_code == 200
    data = second.json()
    assert data["status"] == "connected"
    assert data["execution_mode_active"] == "local_preferred"
    assert data["monitoring_config"]["log_directory"] == "C:/logs"
    assert data["monitoring_config"]["analysis_interval_seconds"] == 15
    assert data["monitoring_config"]["alert_threshold"] == 9
    assert data["bridge_session_token"]
    assert _state_module.user_connections["user_42"]["registration_config"] == {
        "log_directory": "C:/logs",
        "analysis_interval": 15,
        "log_patterns": ".*\\.log$",
        "alert_threshold": 9,
        "local_allowed_roots": [],
    }


def test_connection_configure_rejects_invalid_local_bridge_endpoint(
    client: TestClient,
) -> None:
    response = client.post(
        "/connection/configure",
        json={
            "user_id": "42",
            "user_endpoint": "http://localhost:8080",
            "execution_mode": "local_preferred",
            "local_bridge_endpoint": "not-a-url",
            "registration": {
                "os": "windows",
                "arch": "amd64",
                "log_directory": "C:/logs",
                "analysis_interval": 15,
            },
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "error"
    assert "local_bridge_endpoint must be a valid http or https URL" in data["message"]


def test_local_agent_register_requires_user_id_even_with_valid_session(
    client: TestClient,
) -> None:
    cfg = client.post(
        "/connection/configure",
        json={
            "user_id": "42",
            "user_endpoint": "http://localhost:8080",
            "execution_mode": "local_preferred",
            "local_bridge_endpoint": "http://127.0.0.1:8727",
            "registration": {
                "os": "windows",
                "arch": "amd64",
                "log_directory": "C:/logs",
                "analysis_interval": 15,
            },
        },
    )
    assert cfg.status_code == 200
    bridge_session_token = cfg.json().get("bridge_session_token")
    assert bridge_session_token

    reg = client.post(
        "/local-agent/register",
        json={
            "bridge_session_token": bridge_session_token,
            "bridge_endpoint": "http://127.0.0.1:8727",
            "bridge_version": "0.1.0",
            "os": "windows",
            "arch": "amd64",
        },
    )
    assert reg.status_code == 200
    reg_data = reg.json()
    assert reg_data["status"] == "error"
    assert "user_id and bridge_session_token are required" in reg_data["message"]


def test_connection_notify_rejects_invalid_agent_endpoint(client: TestClient) -> None:
    response = client.post(
        "/connection/notify",
        json={
            "agent_id": "peer-agent",
            "agent_endpoint": "ftp://peer.example",
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "rejected"
    assert "agent_endpoint must be a valid http or https URL" in data["message"]


# ---------------------------------------------------------------------------
# Task-parameter validation regression tests
# ---------------------------------------------------------------------------


def test_task_invalid_severity_threshold(client: TestClient) -> None:
    """An unrecognised severity_threshold must be rejected with a clear error."""
    response = client.post(
        "/task",
        json={
            "operation": "analyze_logs",
            "parameters": {
                "content": "ERROR something bad",
                "severity_threshold": "ultra-critical",  # not in valid set
            },
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "failed"
    assert "severity_threshold" in data["error"]["message"]


def test_task_invalid_severity_threshold_search_patterns(client: TestClient) -> None:
    """search_patterns also rejects invalid severity_threshold."""
    response = client.post(
        "/task",
        json={
            "operation": "search_patterns",
            "parameters": {
                "content": "ERROR something bad",
                "pattern": "ERROR",
                "severity_threshold": "super-warning",
            },
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "failed"
    assert "severity_threshold" in data["error"]["message"]


def test_task_unsupported_encoding_is_rejected(
    client: TestClient, tmp_path: "Path"
) -> None:
    """Unknown codec name must fail with a clear message before any file I/O."""
    log_file = tmp_path / "test.log"
    log_file.write_text("ERROR test line")
    response = client.post(
        "/task",
        json={
            "operation": "analyze_logs",
            "parameters": {
                "log_path": str(log_file),
                "encoding": "not-a-real-encoding-xyz",
            },
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "failed"
    assert "unsupported encoding" in data["error"]["message"].lower()


def test_task_search_patterns_invalid_regex_rejected(client: TestClient) -> None:
    """A malformed regex pattern must fail with a clear validation error."""
    response = client.post(
        "/task",
        json={
            "operation": "search_patterns",
            "parameters": {
                "content": "ERROR test line",
                "pattern": "[invalid(regex",  # malformed
                "pattern_mode": "regex",
            },
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "failed"
    assert "invalid regex" in data["error"]["message"].lower()


def test_task_valid_regex_pattern_accepted(client: TestClient) -> None:
    """A valid regex pattern in regex mode must execute successfully."""
    response = client.post(
        "/task",
        json={
            "operation": "search_patterns",
            "parameters": {
                "content": "ERROR something\nINFO ok",
                "pattern": r"(ERROR|FAIL)",
                "pattern_mode": "regex",
            },
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["result"]["matched_lines"] == 1


def test_task_log_path_outside_allowed_roots_is_blocked(
    client: TestClient, tmp_path: "Path"
) -> None:
    """log_path outside the connection's allowed_roots must be rejected."""
    safe_dir = tmp_path / "safe"
    safe_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.log"
    outside_file.write_text("top secret content")

    # Configure connection with restricted allowed roots
    cfg = client.post(
        "/connection/configure",
        json={
            "user_id": "pathtest",
            "user_endpoint": "http://localhost:8080",
            "execution_mode": "remote_only",
            "registration": {
                "log_directory": str(safe_dir),
                "analysis_interval": 15,
                "local_allowed_roots": [str(safe_dir)],
            },
        },
    )
    assert cfg.json()["status"] == "connected"

    # Use auth token that resolves user_id as "pathtest"
    response = client.post(
        "/task",
        json={
            "operation": "analyze_logs",
            "parameters": {"log_path": str(outside_file)},
        },
        headers={"Authorization": "Bearer agt-pathtest-1234567890"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "failed"
    assert "outside allowed" in data["error"]["message"]


def test_task_log_path_inside_allowed_roots_succeeds(
    client: TestClient, tmp_path: "Path"
) -> None:
    """log_path inside allowed_roots must be readable without error."""
    safe_dir = tmp_path / "safe"
    safe_dir.mkdir()
    safe_file = safe_dir / "app.log"
    safe_file.write_text("ERROR something bad\nINFO heartbeat")

    cfg = client.post(
        "/connection/configure",
        json={
            "user_id": "pathtest2",
            "user_endpoint": "http://localhost:8080",
            "execution_mode": "remote_only",
            "registration": {
                "log_directory": str(safe_dir),
                "analysis_interval": 15,
                "local_allowed_roots": [str(safe_dir)],
            },
        },
    )
    assert cfg.json()["status"] == "connected"

    response = client.post(
        "/task",
        json={
            "operation": "analyze_logs",
            "parameters": {"log_path": str(safe_file)},
        },
        headers={"Authorization": "Bearer agt-pathtest2-1234567890"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["result"]["analyzed_lines"] == 2


def test_task_health_check_full_returns_diagnostics(client: TestClient) -> None:
    """check_type='full' must include a diagnostics sub-object."""
    response = client.post(
        "/task",
        json={
            "operation": "health_check",
            "parameters": {"check_type": "full"},
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    result = data["result"]
    assert result.get("check_type") == "full"
    assert "diagnostics" in result
    diag = result["diagnostics"]
    assert "python_version" in diag
    assert "platform" in diag
    assert "task_queue_depth" in diag
    assert "disk_free_mb" in diag


def test_task_health_check_quick_does_not_include_diagnostics(
    client: TestClient,
) -> None:
    """check_type='quick' must NOT include the diagnostics sub-object."""
    response = client.post(
        "/task",
        json={
            "operation": "health_check",
            "parameters": {"check_type": "quick"},
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    result = data["result"]
    assert result.get("check_type") == "quick"
    assert "diagnostics" not in result


def test_task_health_check_invalid_check_type_rejected(client: TestClient) -> None:
    """An unrecognised check_type must cause a task failure with a clear error."""
    response = client.post(
        "/task",
        json={
            "operation": "health_check",
            "parameters": {"check_type": "extreme"},
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "failed"
    assert "check_type" in data["error"]["message"]


def test_task_id_conflict_for_active_task(client: TestClient) -> None:
    """Submitting the same task_id while it is still active must be rejected."""
    # First submission (async) → task enters 'queued' state
    resp1 = client.post(
        "/task",
        json={
            "task_id": "conflict-task-001",
            "operation": "health_check",
            "parameters": {},
            "async": True,
        },
    )
    assert resp1.status_code == 202
    assert resp1.json()["status"] == "queued"

    # Immediately re-submit same task_id → conflict
    resp2 = client.post(
        "/task",
        json={
            "task_id": "conflict-task-001",
            "operation": "health_check",
            "parameters": {},
        },
    )
    assert resp2.status_code == 200
    data = resp2.json()
    assert data["status"] == "invalid"
    assert data["error"]["code"] == "TASK_ID_CONFLICT"
    assert "conflict-task-001" in data["error"]["message"]


def test_task_id_reuse_allowed_after_completion(client: TestClient) -> None:
    """A task_id that previously completed may be reused without conflict."""
    # Run sync task first → completes immediately
    resp1 = client.post(
        "/task",
        json={
            "task_id": "reuse-task-001",
            "operation": "health_check",
            "parameters": {},
        },
    )
    assert resp1.json()["status"] == "success"

    # Same task_id OK after completion
    resp2 = client.post(
        "/task",
        json={
            "task_id": "reuse-task-001",
            "operation": "health_check",
            "parameters": {},
        },
    )
    assert resp2.status_code == 200
    assert resp2.json()["status"] == "success"


def test_heartbeat_with_progress_updates_task_state(client: TestClient) -> None:
    """Heartbeat with a progress value must reflect in the task status response."""
    # Bridge setup
    cfg = client.post(
        "/connection/configure",
        json={
            "user_id": "42",
            "user_endpoint": "http://localhost:8080",
            "execution_mode": "local_preferred",
            "local_bridge_endpoint": "http://127.0.0.1:8727",
            "registration": {
                "os": "windows",
                "arch": "amd64",
                "log_directory": "C:/logs",
                "analysis_interval": 15,
            },
        },
    )
    bridge_session_token = cfg.json()["bridge_session_token"]

    reg = client.post(
        "/local-agent/register",
        json={
            "user_id": "42",
            "bridge_session_token": bridge_session_token,
            "bridge_endpoint": "http://127.0.0.1:8727",
            "bridge_version": "0.1.0",
            "os": "windows",
            "arch": "amd64",
            "capabilities": ["job_execution"],
        },
    )
    bridge_access_token = reg.json()["bridge_access_token"]

    # Submit async task
    client.post(
        "/task",
        json={
            "task_id": "hb-progress-task-001",
            "operation": "analyze_logs",
            "parameters": {"source": "auth.log", "content": "ERROR x"},
            "execution_mode": "local_preferred",
            "async": True,
            "user_id": "42",
        },
    )

    # Bridge claims the job
    client.post(
        "/local-agent/jobs/next",
        headers={"Authorization": f"Bearer {bridge_access_token}"},
        json={},
    )

    # Send heartbeat with progress=55
    hb = client.post(
        "/local-agent/jobs/hb-progress-task-001/heartbeat",
        headers={"Authorization": f"Bearer {bridge_access_token}"},
        json={"progress": 55, "message": "halfway done"},
    )
    assert hb.json()["status"] == "ok"

    # Task status must reflect new progress
    status_data = client.get("/task/status/hb-progress-task-001").json()
    assert status_data["progress"] == 55


def test_task_negative_timeout_treated_as_no_timeout(client: TestClient) -> None:
    """A negative timeout value must be silently treated as 'no timeout'."""
    response = client.post(
        "/task",
        json={
            "operation": "health_check",
            "parameters": {},
            "timeout": -10,
        },
    )
    assert response.status_code == 200
    data = response.json()
    # Task should complete normally, not timeout-fail
    assert data["status"] == "success"


def test_local_bridge_result_coerces_string_float_fields(client: TestClient) -> None:
    """risk_score and error_rate from bridge as strings must be coerced to floats."""
    cfg = client.post(
        "/connection/configure",
        json={
            "user_id": "42",
            "user_endpoint": "http://localhost:8080",
            "execution_mode": "local_preferred",
            "local_bridge_endpoint": "http://127.0.0.1:8727",
            "registration": {
                "os": "windows",
                "arch": "amd64",
                "log_directory": "C:/logs",
                "analysis_interval": 15,
            },
        },
    )
    bridge_session_token = cfg.json()["bridge_session_token"]

    reg = client.post(
        "/local-agent/register",
        json={
            "user_id": "42",
            "bridge_session_token": bridge_session_token,
            "bridge_endpoint": "http://127.0.0.1:8727",
            "bridge_version": "0.1.0",
            "os": "windows",
            "arch": "amd64",
            "capabilities": ["job_execution"],
        },
    )
    bridge_access_token = reg.json()["bridge_access_token"]

    client.post(
        "/task",
        json={
            "task_id": "float-coerce-001",
            "operation": "analyze_logs",
            "parameters": {"source": "test.log", "content": "INFO ok"},
            "execution_mode": "local_preferred",
            "async": True,
            "user_id": "42",
        },
    )

    client.post(
        "/local-agent/jobs/next",
        headers={"Authorization": f"Bearer {bridge_access_token}"},
        json={},
    )

    # Submit result with string-encoded float values
    submit = client.post(
        "/local-agent/jobs/float-coerce-001/result",
        headers={"Authorization": f"Bearer {bridge_access_token}"},
        json={
            "status": "completed",
            "result": {
                "source": "test.log",
                "analyzed_lines": 1,
                "matched_lines": 0,
                "summary": "ok",
                "risk_score": "23.5",   # string — must be coerced
                "error_rate": "0.10",  # string — must be coerced
                "risk_level": "low",
            },
        },
    )
    assert submit.json()["status"] == "received"

    result = client.get("/task/status/float-coerce-001").json()["result"]
    assert result["risk_score"] == 23.5
    assert result["error_rate"] == pytest.approx(0.1, abs=1e-9)


def test_task_user_supplied_allowed_roots_are_stripped_and_replaced(
    client: TestClient, tmp_path: "Path"
) -> None:
    """A user-supplied 'allowed_roots' in task parameters must be ignored; only
    the connection-configured roots are enforced."""
    safe_dir = tmp_path / "safe"
    safe_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.log"
    outside_file.write_text("secret")

    client.post(
        "/connection/configure",
        json={
            "user_id": "striptest",
            "user_endpoint": "http://localhost:8080",
            "execution_mode": "remote_only",
            "registration": {
                "log_directory": str(safe_dir),
                "analysis_interval": 15,
                "local_allowed_roots": [str(safe_dir)],
            },
        },
    )

    # Attacker tries to bypass by setting allowed_roots to [] in parameters
    response = client.post(
        "/task",
        json={
            "operation": "analyze_logs",
            "parameters": {
                "log_path": str(outside_file),
                "allowed_roots": [],  # bypass attempt — must be ignored
            },
        },
        headers={"Authorization": "Bearer agt-striptest-1234567890"},
    )
    assert response.status_code == 200
    data = response.json()
    # The connection-configured roots are used; outside path is still blocked
    assert data["status"] == "failed"
    assert "outside allowed" in data["error"]["message"]


def test_alert_dispatch_occurs_when_risk_exceeds_threshold(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent_events: list[dict] = []

    async def _fake_post(user_endpoint: str, payload: dict) -> None:
        sent_events.append({"endpoint": user_endpoint, "payload": payload})

    monkeypatch.setattr(_tasks_module, "_post_desktop_connection_event", _fake_post)

    cfg = client.post(
        "/connection/configure",
        json={
            "user_id": "alert-user",
            "user_endpoint": "http://desktop.example",
            "execution_mode": "remote_only",
            "registration": {
                "os": "windows",
                "arch": "amd64",
                "log_directory": "C:/logs",
                "analysis_interval": 15,
                "alert_threshold": 70,
            },
        },
    )
    assert cfg.status_code == 200

    response = client.post(
        "/task",
        json={
            "operation": "analyze_logs",
            "parameters": {
                "source": "auth.log",
                "content": "CRITICAL breach\nCRITICAL kernel panic\nCRITICAL compromise",
            },
        },
        headers={"Authorization": "Bearer agt-alert-user-1234567890"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["alert_dispatch"]["delivery_attempted"] is True
    assert data["alert_dispatch"]["reason"] == "threshold_exceeded"
    assert data["alert_dispatch"]["threshold_scale"] == "0-100"
    assert len(sent_events) == 1
    assert sent_events[0]["endpoint"] == "http://desktop.example"
    assert sent_events[0]["payload"]["status"] == "security_alert"


@pytest.mark.asyncio
async def test_alert_dispatch_skips_for_inactive_connection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent_events: list[dict] = []

    async def _fake_post(user_endpoint: str, payload: dict) -> None:
        sent_events.append({"endpoint": user_endpoint, "payload": payload})

    monkeypatch.setattr(_tasks_module, "_post_desktop_connection_event", _fake_post)

    _state_module.user_connections.clear()
    _state_module.user_connections["orphan-user"] = {
        "status": "disconnected",
        "user_endpoint": "http://desktop.example",
        "registration_config": {"alert_threshold": 70},
    }

    dispatch_result = await _tasks_module._dispatch_user_alert_if_needed(
        user_id="orphan-user",
        task_id="task-ownership-check",
        operation="analyze_logs",
        result={
            "risk_score": 92.0,
            "risk_level": "high",
            "error_rate": 0.66,
            "suspicious_events": ["event-1"],
            "source": "auth.log",
            "summary": "critical anomalies detected",
            "matched_lines": 4,
            "analyzed_lines": 9,
        },
    )

    assert dispatch_result["delivery_attempted"] is False
    assert dispatch_result["reason"] == "inactive_connection"
    assert sent_events == []


def test_alert_dispatch_skips_when_below_threshold(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent_events: list[dict] = []

    async def _fake_post(user_endpoint: str, payload: dict) -> None:
        sent_events.append({"endpoint": user_endpoint, "payload": payload})

    monkeypatch.setattr(_tasks_module, "_post_desktop_connection_event", _fake_post)

    cfg = client.post(
        "/connection/configure",
        json={
            "user_id": "alert-user-low",
            "user_endpoint": "http://desktop.example",
            "execution_mode": "remote_only",
            "registration": {
                "os": "windows",
                "arch": "amd64",
                "log_directory": "C:/logs",
                "analysis_interval": 15,
                "alert_threshold": 99,
            },
        },
    )
    assert cfg.status_code == 200

    response = client.post(
        "/task",
        json={
            "operation": "analyze_logs",
            "parameters": {
                "source": "app.log",
                "content": "INFO healthy\nINFO heartbeat",
            },
        },
        headers={"Authorization": "Bearer agt-alert-user-low-1234567890"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "success"
    assert data["alert_dispatch"]["delivery_attempted"] is False
    assert data["alert_dispatch"]["reason"] == "below_threshold"
    assert data["alert_dispatch"]["threshold_scale"] == "0-100"
    assert len(sent_events) == 0


def test_local_bridge_alert_dispatch_handles_missing_risk_score(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent_events: list[dict] = []

    async def _fake_post(user_endpoint: str, payload: dict) -> None:
        sent_events.append({"endpoint": user_endpoint, "payload": payload})

    monkeypatch.setattr(_tasks_module, "_post_desktop_connection_event", _fake_post)

    cfg = client.post(
        "/connection/configure",
        json={
            "user_id": "alert-user-local",
            "user_endpoint": "http://desktop.example",
            "execution_mode": "local_preferred",
            "local_bridge_endpoint": "http://127.0.0.1:8727",
            "registration": {
                "os": "windows",
                "arch": "amd64",
                "log_directory": "C:/logs",
                "analysis_interval": 15,
                "alert_threshold": 1,
            },
        },
    )
    bridge_session_token = cfg.json()["bridge_session_token"]

    reg = client.post(
        "/local-agent/register",
        json={
            "user_id": "alert-user-local",
            "bridge_session_token": bridge_session_token,
            "bridge_endpoint": "http://127.0.0.1:8727",
            "bridge_version": "0.1.0",
            "os": "windows",
            "arch": "amd64",
            "capabilities": ["job_execution"],
        },
    )
    bridge_access_token = reg.json()["bridge_access_token"]

    submit = client.post(
        "/task",
        json={
            "task_id": "alert-local-missing-risk",
            "operation": "analyze_logs",
            "parameters": {"source": "test.log", "content": "ERROR x"},
            "execution_mode": "local_preferred",
            "async": True,
            "user_id": "alert-user-local",
        },
    )
    assert submit.status_code == 202

    next_job = client.post(
        "/local-agent/jobs/next",
        headers={"Authorization": f"Bearer {bridge_access_token}"},
        json={},
    )
    assert next_job.status_code == 200

    result_submit = client.post(
        "/local-agent/jobs/alert-local-missing-risk/result",
        headers={"Authorization": f"Bearer {bridge_access_token}"},
        json={
            "status": "completed",
            "result": {
                "source": "test.log",
                "analyzed_lines": 1,
                "matched_lines": 1,
                "summary": "local result",
                "risk_level": "high",
            },
        },
    )
    assert result_submit.status_code == 200

    status = client.get("/task/status/alert-local-missing-risk").json()
    assert status["status"] == "completed"
    assert status["alert_dispatch"]["delivery_attempted"] is False
    assert status["alert_dispatch"]["reason"] == "missing_risk_score"
    assert status["alert_dispatch"]["threshold_scale"] == "0-100"
    assert len(sent_events) == 0


def test_connection_configure_includes_monitoring_config(
    client: TestClient,
) -> None:
    """monitoring_config in /connection/configure response clarifies alert_threshold scale."""
    resp = client.post(
        "/connection/configure",
        json={
            "user_id": "mon-cfg-user",
            "user_endpoint": "http://desktop.example",
            "execution_mode": "remote_only",
            "registration": {
                "os": "linux",
                "arch": "amd64",
                "log_directory": "/var/log",
                "analysis_interval": 30,
                "alert_threshold": 20,
            },
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    mc = data.get("monitoring_config", {})
    assert mc["alert_threshold"] == 20
    assert mc["log_directory"] == "/var/log"
    assert mc["analysis_interval_seconds"] == 30
    assert "0-100" in mc["alert_threshold_description"]


def test_queue_local_bridge_task_injects_log_directory_into_parameters(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When source is a bare filename and content is absent, the server auto-resolves
    log_path = log_directory / source and adds log_directory to allowed_roots so the
    local bridge can read the actual file instead of simulating with inline content.
    """
    import loganalyzer_agent.bridge as _bridge_module_ref

    monkeypatch.setattr(_bridge_module_ref, "LOCAL_AGENT_ENABLED", True)

    cfg = client.post(
        "/connection/configure",
        json={
            "user_id": "logdir-inject-user",
            "user_endpoint": "http://desktop.example",
            "execution_mode": "local_preferred",
            "local_bridge_endpoint": "http://127.0.0.1:8727",
            "registration": {
                "os": "linux",
                "arch": "amd64",
                "log_directory": "/var/log/app",
                "analysis_interval": 60,
                "alert_threshold": 5,
            },
        },
    )
    assert cfg.status_code == 200
    bridge_session_token = cfg.json()["bridge_session_token"]

    reg = client.post(
        "/local-agent/register",
        json={
            "user_id": "logdir-inject-user",
            "bridge_session_token": bridge_session_token,
            "bridge_endpoint": "http://127.0.0.1:8727",
            "bridge_version": "0.1.0",
            "os": "linux",
            "arch": "amd64",
            "capabilities": ["job_execution"],
        },
    )
    assert reg.status_code == 200
    bridge_access_token = reg.json()["bridge_access_token"]

    # Submit a task with only `source` — no content and no log_path.
    submit = client.post(
        "/task",
        json={
            "task_id": "logdir-inject-task",
            "operation": "analyze_logs",
            "parameters": {"source": "secure.log"},
            "execution_mode": "local_preferred",
            "async": True,
            "user_id": "logdir-inject-user",
        },
    )
    assert submit.status_code == 202

    # Pull the queued job and inspect the parameters the server injected.
    next_job_resp = client.post(
        "/local-agent/jobs/next",
        headers={"Authorization": f"Bearer {bridge_access_token}"},
        json={},
    )
    assert next_job_resp.status_code == 200
    job_payload = next_job_resp.json()
    assert job_payload["status"] == "job"

    params = job_payload["job"]["parameters"]
    # The server must have resolved: log_path = log_directory / source.
    # Use pathlib for cross-platform comparison (Windows uses backslashes).
    import pathlib as _pl
    expected_log_path = str(_pl.Path("/var/log/app") / "secure.log")
    assert params.get("log_path") == expected_log_path
    # And added the log_directory to allowed_roots so the bridge has permission.
    allowed_roots = params.get("allowed_roots", [])
    assert "/var/log/app" in allowed_roots
