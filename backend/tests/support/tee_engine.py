"""Shared test support for TEE engine behavior."""

from __future__ import annotations

import json
import struct
import time
from pathlib import Path
from typing import ClassVar

from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    ExecutionMode,
    build_execution_binding_digest,
)
from backend.app.policy.tee_runtime import protocol
from backend.app.policy.tee_runtime.transport import SecureInferenceProbeFingerprint

_PROTOCOL_PROBE_PAYLOAD = (
    bytes([protocol.INFER_INPUT_PROMPT_TAG, 0x00]) + struct.pack("<f", 0.0) + b"probe"
)


class FakeClient:
    """In-memory transport used to test the TEE client facade."""

    _stable_secure_inference_probe_cache: ClassVar[
        dict[
            tuple[
                str,
                tuple[int, int, int],
                SecureInferenceProbeFingerprint,
            ],
            str,
        ]
    ] = {}
    _validation_recoverable_secure_inference_probe_cache: ClassVar[
        dict[
            tuple[
                str,
                tuple[int, int, int],
                SecureInferenceProbeFingerprint,
            ],
            tuple[float, str],
        ]
    ] = {}

    def __init__(
        self,
        send_responses: dict[int, list[bytes]],
        json_responses: dict[int, list[dict[str, object]]],
        *,
        probe_exception: Exception | None = None,
        socket_path: str = "tagw_ta.sock",
        socket_instance_identity: tuple[int, int, int] | None = (1, 1, 1),
        timeout_seconds: float = 5.0,
    ) -> None:
        self._send_responses = send_responses
        self._json_responses = json_responses
        self._probe_exception = probe_exception
        self._socket_path = socket_path
        self._socket_instance_identity = socket_instance_identity
        self._timeout_seconds = timeout_seconds
        self.send_calls: list[tuple[int, bytes]] = []
        self.json_calls: list[tuple[int, dict[str, object]]] = []
        self.closed = False

    def send_recv(self, cmd: int, payload: bytes) -> bytes:
        """Return the next queued binary response for one command."""
        self.send_calls.append((cmd, payload))
        if cmd == protocol.CMD_INFER_RISK and payload == _PROTOCOL_PROBE_PAYLOAD:
            if self._probe_exception is not None:
                raise self._probe_exception
            queue = self._send_responses.get(cmd, [])
            if not queue or (len(queue) == 1 and len(queue[0]) > 1):
                return _build_infer_result_response(
                    0,
                    0.01,
                    bytes.fromhex("11" * 32),
                    bytes.fromhex("22" * 32),
                    generation=1,
                )
        queue = self._send_responses[cmd]
        if cmd == protocol.CMD_INFER_STATUS and len(queue) == 1:
            return queue[0]
        return queue.pop(0)

    def request_json(self, cmd: int, payload: dict[str, object]) -> dict[str, object]:
        """Return the next queued JSON response for one command."""
        self.json_calls.append((cmd, payload))
        queue = self._json_responses[cmd]
        return queue.pop(0)

    def close(self) -> None:
        """Mark the fake transport as closed."""
        self.closed = True

    def is_usable(self) -> bool:
        """Return whether the fake transport can still be reused."""
        return not self.closed

    def _probe_cache_key(
        self,
        fingerprint: SecureInferenceProbeFingerprint,
    ) -> tuple[str, tuple[int, int, int], SecureInferenceProbeFingerprint] | None:
        if self._socket_instance_identity is None:
            return None
        return (self._socket_path, self._socket_instance_identity, fingerprint)

    def get_stable_secure_inference_probe_cache(
        self,
        fingerprint: SecureInferenceProbeFingerprint,
    ) -> str | None:
        """Return the cached stable terminal prompt-probe blocker."""
        key = self._probe_cache_key(fingerprint)
        if key is None:
            return None
        return self._stable_secure_inference_probe_cache.get(key)

    def set_stable_secure_inference_probe_cache(
        self,
        fingerprint: SecureInferenceProbeFingerprint,
        blocker: str,
    ) -> None:
        """Store one stable cached terminal blocker."""
        key = self._probe_cache_key(fingerprint)
        if key is None:
            return
        self._stable_secure_inference_probe_cache[key] = blocker
        self._validation_recoverable_secure_inference_probe_cache.pop(key, None)

    def get_validation_recoverable_secure_inference_probe_cache(
        self,
        fingerprint: SecureInferenceProbeFingerprint,
    ) -> str | None:
        """Return one short-lived validation-only probe blocker."""
        key = self._probe_cache_key(fingerprint)
        if key is None:
            return None
        cached = self._validation_recoverable_secure_inference_probe_cache.get(key)
        if cached is None:
            return None
        expires_at, blocker = cached
        if expires_at <= time.monotonic():
            self._validation_recoverable_secure_inference_probe_cache.pop(key, None)
            return None
        return blocker

    def set_validation_recoverable_secure_inference_probe_cache(
        self,
        fingerprint: SecureInferenceProbeFingerprint,
        blocker: str,
    ) -> None:
        """Remember one recoverable validation blocker long enough to throttle retries."""
        ttl_seconds = min(self._timeout_seconds, 1.0)
        key = self._probe_cache_key(fingerprint)
        if key is None:
            return
        self._validation_recoverable_secure_inference_probe_cache[key] = (
            time.monotonic() + ttl_seconds,
            blocker,
        )

    def clear_validation_recoverable_secure_inference_probe_cache(
        self,
        fingerprint: SecureInferenceProbeFingerprint,
    ) -> None:
        """Drop any short-lived recoverable probe blocker for this runtime fingerprint."""
        key = self._probe_cache_key(fingerprint)
        if key is None:
            return
        self._validation_recoverable_secure_inference_probe_cache.pop(key, None)


def _write_attestation_public_key(path: Path) -> None:
    path.write_text("placeholder-public-key", encoding="utf-8")


def _patch_runtime_client(monkeypatch, fake_client: FakeClient, nonce: bytes) -> None:
    monkeypatch.setattr(
        "backend.app.policy.tee_engine.TASocketClient",
        lambda *args, **kwargs: fake_client,
    )
    monkeypatch.setattr(
        "backend.app.policy.tee_engine_runtime.TASocketClient",
        lambda *args, **kwargs: fake_client,
    )
    monkeypatch.setattr(
        "backend.app.policy.tee_runtime.attestation.os.urandom",
        lambda _: nonce,
    )
    monkeypatch.setattr(
        "backend.app.policy.tee_runtime.attestation._verify_quote",
        lambda *args, **kwargs: True,
    )


def _build_attest_response(
    nonce: bytes,
    measurement: bytes,
    generation: int = 2,
    *,
    binding_hash: str = "de" * 32,
) -> bytes:
    del nonce
    quote = {
        "measurement": measurement.hex(),
        "secure_inference_generation": generation,
        "runtime_binding_hash": binding_hash,
        "storage_state": "ready",
        "storage_reason": "none",
        "persisted_generation": generation,
        "witness_generation": generation,
        "issued_at": 1711111111,
        "key_id": "local-ed25519-v1",
        "evidence_type": "ed25519-local-quote",
        "signature": "aa" * 64,
    }
    return bytes([protocol.STATUS_OK]) + json.dumps(quote).encode("utf-8")


def _build_infer_status_response(
    *,
    ready: bool,
    feature_dim: int,
    hidden_dim: int,
    output_dim: int,
    encoder_measurement: bytes,
    head_measurement: bytes,
    generation: int = 0,
    storage_state: int = 1,
    persisted_generation: int = 0,
    witness_generation: int = 0,
    binding_hash: bytes = bytes.fromhex("de" * 32),
    execution_binding_hash: bytes | None = None,
    encoder_load_epoch: int = 0,
    head_load_epoch: int = 0,
    storage_reason: str = "none",
) -> bytes:
    resolved_execution_binding_hash = execution_binding_hash or binding_hash
    return (
        bytes([protocol.STATUS_OK, int(ready)])
        + struct.pack("<III", feature_dim, hidden_dim, output_dim)
        + encoder_measurement
        + head_measurement
        + struct.pack("<I", generation)
        + bytes([storage_state])
        + struct.pack("<I", persisted_generation)
        + struct.pack("<I", witness_generation)
        + binding_hash
        + resolved_execution_binding_hash
        + struct.pack("<I", encoder_load_epoch)
        + struct.pack("<I", head_load_epoch)
        + bytes([len(storage_reason)])
        + storage_reason.encode("utf-8")
    )


def _build_infer_result_response(
    risk_level: int,
    score: float,
    encoder_measurement: bytes,
    head_measurement: bytes,
    *,
    generation: int = 0,
    buffer_epoch: int = 0,
    execution_input_origin: int = 1,
    execution_runtime_binding_hash: bytes = bytes.fromhex("dd" * 32),
    encoder_load_epoch: int = 3,
    head_load_epoch: int = 4,
    execution_binding_digest: bytes | None = None,
    execution_input_hash: bytes = bytes.fromhex("bb" * 32),
    execution_proof: bytes = bytes.fromhex("cc" * 32),
) -> bytes:
    if execution_binding_digest is None:
        input_origin = {
            1: ExecutionInputOrigin.PROMPT,
            2: ExecutionInputOrigin.SHARED_BUFFER,
            3: ExecutionInputOrigin.RAW_VECTOR,
        }.get(execution_input_origin)
        if input_origin is not None:
            execution_binding = ExecutionBinding(
                mode={
                    ExecutionInputOrigin.PROMPT: ExecutionMode.PROMPT_INFERENCE,
                    ExecutionInputOrigin.SHARED_BUFFER: ExecutionMode.SHARED_BUFFER_INFERENCE,
                    ExecutionInputOrigin.RAW_VECTOR: ExecutionMode.RAW_VECTOR_INFERENCE,
                }[input_origin],
                input_origin=input_origin,
                runtime_generation=generation,
                runtime_binding_hash=execution_runtime_binding_hash.hex(),
                encoder_measurement=encoder_measurement.hex(),
                head_measurement=head_measurement.hex(),
                encoder_load_epoch=encoder_load_epoch,
                head_load_epoch=head_load_epoch,
                buffer_epoch=buffer_epoch or None,
            )
            execution_binding_digest = bytes.fromhex(
                build_execution_binding_digest(execution_binding)
            )
        else:
            execution_binding_digest = bytes.fromhex("aa" * 32)
    return (
        bytes([protocol.STATUS_OK, risk_level])
        + struct.pack("<f", score)
        + encoder_measurement
        + head_measurement
        + struct.pack("<I", generation)
        + struct.pack("<I", buffer_epoch)
        + bytes([execution_input_origin])
        + execution_runtime_binding_hash
        + struct.pack("<I", encoder_load_epoch)
        + struct.pack("<I", head_load_epoch)
        + execution_binding_digest
        + execution_input_hash
        + execution_proof
    )


def _build_measurement_log_response() -> bytes:
    pcr = bytes.fromhex("aa" * 32)
    runtime_event = (
        struct.pack("<I", 0)
        + bytes([1])
        + bytes.fromhex("bb" * 32)
        + struct.pack("<I", 0)
        + struct.pack("<I", 0)
        + struct.pack("<I", 0)
        + bytes([0])
        + bytes([7])
        + b"runtime"
    )
    encoder_event = (
        struct.pack("<I", 1)
        + bytes([0x10])
        + bytes.fromhex("cc" * 32)
        + struct.pack("<I", 7)
        + struct.pack("<I", 3)
        + struct.pack("<I", 0)
        + bytes([0])
        + bytes([12])
        + b"risk_encoder"
    )
    return bytes([protocol.STATUS_OK]) + pcr + struct.pack("<I", 2) + runtime_event + encoder_event


def _build_component_status_response() -> bytes:
    component_name = b"risk_head"
    measurement = bytes.fromhex("cc" * 32)
    component = (
        struct.pack("<I", 7)
        + bytes([len(component_name)])
        + component_name
        + bytes([2])
        + measurement
        + struct.pack("<I", 3)
    )
    return bytes([protocol.STATUS_OK, 1]) + component


def clear_fake_client_probe_cache() -> None:
    FakeClient._stable_secure_inference_probe_cache.clear()
    FakeClient._validation_recoverable_secure_inference_probe_cache.clear()
