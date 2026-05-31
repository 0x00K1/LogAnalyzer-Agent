"""ARCP integration client for strict TPR + DPoP registration flow."""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import json
import logging
import time
import uuid
from typing import Any, Dict, Optional, Tuple, Union

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .config import (
    ARCP_DPOP_HOST,
    ARCP_DPOP_SCHEME,
    ARCP_FALLBACK_URLS,
    ARCP_HOST_HEADER,
    ARCP_REQUEST_TIMEOUT,
    ARCP_URL,
    ARCP_VERIFY_SSL,
    CONTAINER_IMAGE_FALLBACK,
    CONTAINER_IMAGE_PRIMARY,
    TPR_POLL_INTERVAL_SECONDS,
    TPR_POLL_TIMEOUT_SECONDS,
)

logger = logging.getLogger(__name__)

ResponsePayload = Union[Dict[str, Any], str]


class ARCPRequestError(Exception):
    """Raised when ARCP request processing fails."""


class TPRValidationFailed(Exception):
    """Raised when TPR compliance validation fails."""


class LoganalyzerARCPClient:
    """Async client for ARCP TPR registration and operational updates."""

    def __init__(self) -> None:
        self._base_urls = self._build_base_urls()
        self._active_base_url: Optional[str] = None
        self._request_timeout = float(max(1, ARCP_REQUEST_TIMEOUT))
        self._verify_ssl = ARCP_VERIFY_SSL
        self._host_header = ARCP_HOST_HEADER

        self._temp_token: Optional[str] = None
        self._access_token: Optional[str] = None

        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(self._request_timeout),
            verify=self._verify_ssl,
        )

        self._dpop_private_key = Ed25519PrivateKey.generate()
        self._dpop_jwk = self._build_dpop_public_jwk()

    async def close(self) -> None:
        """Close the underlying HTTP client."""
        await self._client.aclose()

    @property
    def has_access_token(self) -> bool:
        """Return whether an operations access token is currently available."""
        return bool(self._access_token)

    def _build_dpop_public_jwk(self) -> Dict[str, str]:
        public_key = self._dpop_private_key.public_key()
        public_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        x_coord = base64.urlsafe_b64encode(public_bytes).rstrip(b"=").decode("ascii")
        return {"kty": "OKP", "crv": "Ed25519", "x": x_coord}

    def _build_base_urls(self) -> list[str]:
        urls: list[str] = []
        seen: set[str] = set()

        for candidate in [ARCP_URL, *ARCP_FALLBACK_URLS]:
            if not candidate:
                continue
            normalized = candidate.strip().rstrip("/")
            if not normalized:
                continue
            if normalized in seen:
                continue
            urls.append(normalized)
            seen.add(normalized)

        if not urls:
            raise ValueError("No ARCP base URL configured")
        return urls

    def _dpop_htu(self, path: str) -> str:
        clean_path = path if path.startswith("/") else f"/{path}"
        return f"{ARCP_DPOP_SCHEME}://{ARCP_DPOP_HOST}{clean_path}"

    def _generate_dpop_proof(
        self, method: str, path: str, access_token: Optional[str] = None
    ) -> str:
        claims: Dict[str, Any] = {
            "jti": str(uuid.uuid4()),
            "htm": method.upper(),
            "htu": self._dpop_htu(path),
            "iat": int(time.time()),
        }
        if access_token:
            digest = hashlib.sha256(access_token.encode("utf-8")).digest()
            claims["ath"] = (
                base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
            )

        headers = {
            "typ": "dpop+jwt",
            "alg": "EdDSA",
            "jwk": self._dpop_jwk,
        }
        return jwt.encode(
            claims,
            self._dpop_private_key,
            algorithm="EdDSA",
            headers=headers,
        )

    def _build_headers(
        self,
        auth_token: Optional[str] = None,
        use_dpop: bool = False,
        method: Optional[str] = None,
        path: Optional[str] = None,
        access_token_for_ath: Optional[str] = None,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, str]:
        headers: Dict[str, str] = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self._host_header:
            headers["Host"] = self._host_header
        if auth_token:
            headers["Authorization"] = f"Bearer {auth_token}"
        if use_dpop:
            if not method or not path:
                raise ValueError("method and path are required when use_dpop=True")
            headers["DPoP"] = self._generate_dpop_proof(
                method=method,
                path=path,
                access_token=access_token_for_ath,
            )
        if extra_headers:
            headers.update(extra_headers)
        return headers

    def _extract_error(self, payload: ResponsePayload) -> str:
        if isinstance(payload, dict):
            for key in ("detail", "message", "error", "title"):
                value = payload.get(key)
                if isinstance(value, str) and value.strip():
                    return value
            return json.dumps(payload, ensure_ascii=True)
        return str(payload)

    def _should_try_next_base(self, status_code: int, payload: ResponsePayload) -> bool:
        if status_code in {502, 503, 504}:
            return True
        message = self._extract_error(payload).lower()
        return "invalid host header" in message

    async def _make_request(
        self,
        method: str,
        path: str,
        json_body: Optional[Dict[str, Any]] = None,
        auth_token: Optional[str] = None,
        use_dpop: bool = False,
        timeout: Optional[float] = None,
        accept_202: bool = False,
    ) -> Tuple[ResponsePayload, int]:
        clean_path = path if path.startswith("/") else f"/{path}"
        headers = self._build_headers(
            auth_token=auth_token,
            use_dpop=use_dpop,
            method=method,
            path=clean_path,
            access_token_for_ath=auth_token,
        )
        request_timeout = timeout if timeout is not None else self._request_timeout

        base_candidates = (
            [self._active_base_url] + self._base_urls
            if self._active_base_url
            else self._base_urls
        )
        # Deduplicate while preserving order
        seen: set[str] = set()
        ordered_bases: list[str] = []
        for base in base_candidates:
            if not base or base in seen:
                continue
            seen.add(base)
            ordered_bases.append(base)

        last_error: Optional[Exception] = None
        for base_url in ordered_bases:
            url = f"{base_url}{clean_path}"
            try:
                request_kwargs: Dict[str, Any] = {
                    "method": method.upper(),
                    "url": url,
                    "headers": headers,
                    "timeout": request_timeout,
                }
                if json_body is not None:
                    request_kwargs["json"] = json_body

                response = await self._client.request(**request_kwargs)
            except httpx.RequestError as exc:
                last_error = exc
                logger.warning("ARCP request transport error for %s: %s", url, exc)
                continue

            try:
                payload: ResponsePayload = response.json()
            except ValueError:
                payload = response.text

            status_ok = 200 <= response.status_code < 300
            if status_ok or (accept_202 and response.status_code == 202):
                self._active_base_url = base_url
                return payload, response.status_code

            if self._should_try_next_base(response.status_code, payload):
                logger.warning(
                    "ARCP request got retryable HTTP %s at %s",
                    response.status_code,
                    url,
                )
                continue

            error_message = self._extract_error(payload)
            raise ARCPRequestError(
                f"ARCP request failed ({response.status_code}) for {clean_path}: "
                f"{error_message}"
            )

        if last_error:
            raise ARCPRequestError(f"ARCP request failed for {clean_path}: {last_error}")
        raise ARCPRequestError(f"ARCP request failed for {clean_path}: all base URLs failed")

    async def request_temp_token(
        self, agent_id: str, agent_type: str, agent_key: str
    ) -> str:
        payload, _ = await self._make_request(
            method="POST",
            path="/auth/agent/request_temp_token",
            json_body={
                "agent_id": agent_id,
                "agent_type": agent_type,
                "agent_key": agent_key,
            },
            use_dpop=False,
        )
        if not isinstance(payload, dict) or "temp_token" not in payload:
            raise ARCPRequestError("Temp token response missing temp_token")
        self._temp_token = str(payload["temp_token"])
        return self._temp_token

    async def request_attestation_challenge(self, agent_id: str) -> Dict[str, Any]:
        payload, _ = await self._make_request(
            method="POST",
            path="/security/attestation/challenge",
            json_body={"agent_id": agent_id, "attestation_types": ["software"]},
            use_dpop=False,
        )
        if not isinstance(payload, dict):
            raise ARCPRequestError("Unexpected attestation challenge response format")
        return payload

    async def start_validation(
        self, temp_token: str, payload: Dict[str, Any]
    ) -> str:
        response_payload, _ = await self._make_request(
            method="POST",
            path="/auth/agent/validate_compliance",
            json_body=payload,
            auth_token=temp_token,
            use_dpop=True,
            accept_202=True,
        )
        if not isinstance(response_payload, dict):
            raise ARCPRequestError("Unexpected validation start response format")
        validation_id = response_payload.get("validation_id")
        if not validation_id:
            raise ARCPRequestError("Validation start response missing validation_id")
        return str(validation_id)

    async def poll_validation(
        self,
        temp_token: str,
        validation_id: str,
        timeout: float,
        interval: float,
    ) -> Dict[str, Any]:
        started = time.monotonic()
        poll_interval = max(0.5, float(interval))

        while True:
            if time.monotonic() - started > timeout:
                raise ARCPRequestError(
                    f"Validation polling timed out for {validation_id} after {timeout}s"
                )

            payload, _ = await self._make_request(
                method="GET",
                path=f"/auth/agent/validation/{validation_id}",
                auth_token=temp_token,
                use_dpop=False,
            )
            if not isinstance(payload, dict):
                raise ARCPRequestError("Unexpected validation poll response format")

            status = str(payload.get("status", "")).lower()
            if status in {"passed", "failed"}:
                return payload

            retry_after = payload.get("retry_after")
            sleep_for = poll_interval
            if isinstance(retry_after, int) and retry_after > 0:
                sleep_for = float(retry_after)
            elif isinstance(retry_after, float) and retry_after > 0:
                sleep_for = retry_after

            await asyncio.sleep(sleep_for)

    async def register_with_validated_token(
        self,
        validated_token: str,
        registration_payload: Dict[str, Any],
    ) -> Dict[str, Any]:
        payload, _ = await self._make_request(
            method="POST",
            path="/agents/register",
            json_body=registration_payload,
            auth_token=validated_token,
            use_dpop=True,
        )
        if not isinstance(payload, dict):
            raise ARCPRequestError("Unexpected registration response format")
        access_token = payload.get("access_token")
        if isinstance(access_token, str) and access_token:
            self._access_token = access_token
        return payload

    def _is_scan_related_failure(self, validation_errors: list[dict]) -> bool:
        for err in validation_errors:
            if not isinstance(err, dict):
                continue
            err_type = str(err.get("type", "")).lower()
            message = str(err.get("message", "")).lower()
            if "container_scan" in err_type:
                return True
            if "container" in message and "scan" in message:
                return True
            if "container_critical_vulnerabilities" in err_type:
                return True
            if "container_high_vulnerabilities" in err_type:
                return True
            if "container_secrets_detected" in err_type:
                return True
        return False

    def build_minimal_cyclonedx_sbom(self, component_name: str, version: str) -> str:
        return json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.4",
                "version": 1,
                "metadata": {
                    "component": {"name": component_name, "version": version}
                },
                "components": [],
            },
            separators=(",", ":"),
        )

    def build_software_attestation(self, challenge_id: str, nonce: str) -> Dict[str, Any]:
        return {
            "challenge_id": challenge_id,
            "nonce": nonce,
            "type": "software",
        }

    async def _refresh_attestation_for_retry(
        self, agent_id: str, validation_payload: Dict[str, Any]
    ) -> None:
        existing = validation_payload.get("attestation")
        if not isinstance(existing, dict):
            return

        attestation_type = str(existing.get("type", "software")).strip().lower()
        if attestation_type != "software":
            return

        challenge = await self.request_attestation_challenge(agent_id)
        challenge_id = str(challenge.get("challenge_id", ""))
        nonce = str(challenge.get("nonce", ""))
        if not challenge_id or not nonce:
            raise ARCPRequestError(
                "Attestation challenge response missing challenge_id or nonce"
            )
        validation_payload["attestation"] = self.build_software_attestation(
            challenge_id=challenge_id,
            nonce=nonce,
        )

    def _format_validation_errors(self, errors: list[dict]) -> str:
        messages: list[str] = []
        for err in errors:
            if not isinstance(err, dict):
                continue
            err_type = err.get("type")
            message = err.get("message")
            if err_type and message:
                messages.append(f"{err_type}: {message}")
            elif message:
                messages.append(str(message))
            elif err_type:
                messages.append(str(err_type))
        return "; ".join(messages) if messages else "Unknown validation failure"

    def _normalize_validation_errors(self, errors: Any) -> list[dict]:
        if isinstance(errors, list):
            return [err for err in errors if isinstance(err, dict)]
        if isinstance(errors, dict):
            return [errors]
        return []

    async def register_with_tpr(
        self,
        registration_payload: Dict[str, Any],
        validation_payload: Dict[str, Any],
        poll_timeout: Optional[float] = None,
        poll_interval: Optional[float] = None,
    ) -> Dict[str, Any]:
        poll_timeout = float(
            poll_timeout
            if poll_timeout is not None
            else max(10, int(TPR_POLL_TIMEOUT_SECONDS))
        )
        poll_interval = float(
            poll_interval
            if poll_interval is not None
            else max(1, int(TPR_POLL_INTERVAL_SECONDS))
        )

        agent_id = str(registration_payload.get("agent_id", ""))
        agent_type = str(registration_payload.get("agent_type", ""))
        agent_key = str(registration_payload.get("agent_key", ""))
        if not agent_id or not agent_type or not agent_key:
            raise ARCPRequestError(
                "Registration payload must include agent_id, agent_type, and agent_key"
            )

        self._access_token = None
        temp_token = await self.request_temp_token(agent_id, agent_type, agent_key)

        first_validation_payload = copy.deepcopy(validation_payload)
        first_validation_payload["container_image"] = first_validation_payload.get(
            "container_image", CONTAINER_IMAGE_PRIMARY
        )
        first_validation_payload["is_containerized"] = bool(
            first_validation_payload.get("container_image")
        )

        validation_id = await self.start_validation(temp_token, first_validation_payload)
        validation_result = await self.poll_validation(
            temp_token=temp_token,
            validation_id=validation_id,
            timeout=poll_timeout,
            interval=poll_interval,
        )

        if validation_result.get("status") != "passed":
            errors = self._normalize_validation_errors(validation_result.get("errors"))
            should_retry_scan = (
                self._is_scan_related_failure(errors)
                and CONTAINER_IMAGE_FALLBACK
                and CONTAINER_IMAGE_FALLBACK
                != first_validation_payload.get("container_image")
            )
            if should_retry_scan:
                retry_payload = copy.deepcopy(validation_payload)
                retry_payload["container_image"] = CONTAINER_IMAGE_FALLBACK
                retry_payload["is_containerized"] = True
                await self._refresh_attestation_for_retry(agent_id, retry_payload)
                retry_validation_id = await self.start_validation(temp_token, retry_payload)
                validation_result = await self.poll_validation(
                    temp_token=temp_token,
                    validation_id=retry_validation_id,
                    timeout=poll_timeout,
                    interval=poll_interval,
                )

        if validation_result.get("status") != "passed":
            errors = self._normalize_validation_errors(validation_result.get("errors"))
            raise TPRValidationFailed(self._format_validation_errors(errors))

        validated_token = validation_result.get("validated_token")
        if not isinstance(validated_token, str) or not validated_token:
            raise ARCPRequestError("Validation passed but no validated_token was returned")

        registration_request = copy.deepcopy(registration_payload)
        registration_request.pop("agent_key", None)
        registration_response = await self.register_with_validated_token(
            validated_token=validated_token,
            registration_payload=registration_request,
        )
        return registration_response

    async def update_heartbeat(self, agent_id: str) -> None:
        if not self._access_token:
            raise ARCPRequestError("No ARCP access token available for heartbeat")
        await self._make_request(
            method="POST",
            path=f"/agents/{agent_id}/heartbeat",
            auth_token=self._access_token,
            use_dpop=True,
        )

    async def update_metrics(self, agent_id: str, metrics_payload: Dict[str, Any]) -> None:
        if not self._access_token:
            raise ARCPRequestError("No ARCP access token available for metrics")
        await self._make_request(
            method="POST",
            path=f"/agents/{agent_id}/metrics",
            json_body=metrics_payload,
            auth_token=self._access_token,
            use_dpop=True,
        )
