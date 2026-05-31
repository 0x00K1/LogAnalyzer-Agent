"""Registration and heartbeat flow tests for LogAnalyzer ARCP integration."""

from __future__ import annotations

import asyncio

import pytest

from loganalyzer_agent import main as loganalyzer_main
from loganalyzer_agent.arcp_client import ARCPRequestError, TPRValidationFailed


def _reset_registration_state() -> None:
    loganalyzer_main.registration_state["registered"] = False
    loganalyzer_main.registration_state["last_registration_error"] = None
    loganalyzer_main.registration_state["access_token_present"] = False
    loganalyzer_main.registration_state["last_registration_at"] = None


@pytest.mark.asyncio
async def test_register_with_arcp_success(monkeypatch: pytest.MonkeyPatch) -> None:
    _reset_registration_state()
    loganalyzer_main.arcp_client._access_token = None

    async def fake_challenge(agent_id: str) -> dict:
        assert agent_id == loganalyzer_main.AGENT_ID
        return {"challenge_id": "challenge-1", "nonce": "nonce-1"}

    async def fake_register_with_tpr(*, registration_payload: dict, validation_payload: dict, **_) -> dict:
        assert registration_payload["agent_id"] == loganalyzer_main.AGENT_ID
        assert validation_payload["agent_id"] == loganalyzer_main.AGENT_ID
        loganalyzer_main.arcp_client._access_token = "ops-token"
        return {"status": "success"}

    monkeypatch.setattr(loganalyzer_main.arcp_client, "request_attestation_challenge", fake_challenge)
    monkeypatch.setattr(loganalyzer_main.arcp_client, "register_with_tpr", fake_register_with_tpr)

    ok = await loganalyzer_main._register_with_arcp()
    assert ok is True
    assert loganalyzer_main.registration_state["registered"] is True
    assert loganalyzer_main.registration_state["last_registration_error"] is None
    assert loganalyzer_main.registration_state["access_token_present"] is True
    assert loganalyzer_main.registration_state["last_registration_at"] is not None


@pytest.mark.asyncio
async def test_register_with_arcp_validation_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    _reset_registration_state()
    loganalyzer_main.arcp_client._access_token = None

    async def fake_challenge(_: str) -> dict:
        return {"challenge_id": "challenge-1", "nonce": "nonce-1"}

    async def fake_register_with_tpr(**_) -> dict:
        raise TPRValidationFailed("endpoint validation failed")

    monkeypatch.setattr(loganalyzer_main.arcp_client, "request_attestation_challenge", fake_challenge)
    monkeypatch.setattr(loganalyzer_main.arcp_client, "register_with_tpr", fake_register_with_tpr)

    ok = await loganalyzer_main._register_with_arcp()
    assert ok is False
    assert loganalyzer_main.registration_state["registered"] is False
    assert "endpoint validation failed" in str(loganalyzer_main.registration_state["last_registration_error"])


@pytest.mark.asyncio
async def test_heartbeat_failure_moves_registration_to_degraded(monkeypatch: pytest.MonkeyPatch) -> None:
    loganalyzer_main.registration_state["registered"] = True
    loganalyzer_main.registration_state["last_registration_error"] = None
    loganalyzer_main.arcp_client._access_token = "ops-token"

    async def fake_update_heartbeat(_: str) -> None:
        raise ARCPRequestError("heartbeat update failed")

    async def fake_update_metrics(_: str, __: dict) -> None:
        return None

    async def cancel_sleep(_: float) -> None:
        raise asyncio.CancelledError()

    monkeypatch.setattr(loganalyzer_main.arcp_client, "update_heartbeat", fake_update_heartbeat)
    monkeypatch.setattr(loganalyzer_main.arcp_client, "update_metrics", fake_update_metrics)
    monkeypatch.setattr(loganalyzer_main.asyncio, "sleep", cancel_sleep)

    with pytest.raises(asyncio.CancelledError):
        await loganalyzer_main.heartbeat_task()

    assert loganalyzer_main.registration_state["registered"] is False
    assert "heartbeat update failed" in str(loganalyzer_main.registration_state["last_registration_error"])
