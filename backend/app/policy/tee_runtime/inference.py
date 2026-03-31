"""Secure inference helpers for the Secure World runtime."""

from __future__ import annotations

import struct

from backend.app.policy.engine import SecureInferenceDecision
from backend.app.policy.tee_runtime.inference_result import parse_inference_result
from backend.app.policy.tee_runtime.inference_status import (
    SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE,
    SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE,
    SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE,
    SECURE_INFERENCE_PROTOCOL_PROBE_TRANSPORT_MESSAGE,
    SECURE_INFERENCE_PROTOCOL_UNAVAILABLE_MESSAGE,
    SECURE_INFERENCE_STATUS_INVALID_MESSAGE,
    refresh_prompt_inference_status,
    refresh_secure_inference_status,
    secure_inference_probe_fingerprint,
)
from backend.app.policy.tee_runtime.protocol import (
    CMD_INFER_RISK,
    CMD_REGISTER_SHARED_MEM,
    CMD_RELEASE_SHARED_MEM,
    INFER_FLAG_INCLUDE_EXECUTION_PROOF,
    INFER_INPUT_BUFFER_REF_TAG,
    INFER_INPUT_PROMPT_TAG,
    INFER_INPUT_RAW_VECTOR_TAG,
    SHMEM_INPUT,
    STATUS_OK,
)
from backend.app.policy.tee_runtime.transport import TASocketClient


def infer_risk_from_features(
    client: TASocketClient,
    features: tuple[float, ...],
    threshold: float,
    *,
    include_execution_proof: bool = False,
) -> SecureInferenceDecision:
    """Run the protected risk head on Normal World feature vectors."""
    return _infer_via_shared_memory(
        client,
        features,
        threshold,
        include_execution_proof=include_execution_proof,
    )


def infer_risk_from_raw_vector(
    client: TASocketClient,
    features: tuple[float, ...],
    threshold: float,
) -> SecureInferenceDecision:
    """Run the protected risk head on a direct raw-vector payload."""
    payload = (
        bytes([INFER_INPUT_RAW_VECTOR_TAG, 0x00])
        + struct.pack("<If", len(features), threshold)
        + struct.pack(f"<{len(features)}f", *features)
    )
    response = client.send_recv(CMD_INFER_RISK, payload)
    return parse_inference_result(response, "CMD_INFER_RISK (raw-vector) failed")


def infer_risk_from_prompt(
    client: TASocketClient,
    prompt: str,
    threshold: float,
    *,
    include_execution_proof: bool = False,
) -> SecureInferenceDecision:
    """Run the protected tokenizer, encoder, and head pipeline on the raw prompt."""
    flags = INFER_FLAG_INCLUDE_EXECUTION_PROOF if include_execution_proof else 0
    payload = (
        bytes([INFER_INPUT_PROMPT_TAG, flags])
        + struct.pack("<f", threshold)
        + prompt.encode("utf-8")
    )
    response = client.send_recv(CMD_INFER_RISK, payload)
    return parse_inference_result(response, "CMD_INFER_RISK (prompt) failed")


def register_shared_memory(
    client: TASocketClient,
    buffer_id: int,
    data: bytes,
    flags: int = SHMEM_INPUT,
) -> None:
    """Register one shared buffer with the runtime."""
    payload = struct.pack("<IIB", buffer_id, len(data), flags) + data
    response = client.send_recv(CMD_REGISTER_SHARED_MEM, payload)
    if len(response) < 1 or response[0] != STATUS_OK:
        msg = f"CMD_REGISTER_SHARED_MEM failed for buffer {buffer_id}"
        raise RuntimeError(msg)


def release_shared_memory(client: TASocketClient, buffer_id: int) -> None:
    """Release one shared buffer from the runtime."""
    payload = struct.pack("<I", buffer_id)
    response = client.send_recv(CMD_RELEASE_SHARED_MEM, payload)
    if len(response) < 1 or response[0] != STATUS_OK:
        msg = f"CMD_RELEASE_SHARED_MEM failed for buffer {buffer_id}"
        raise RuntimeError(msg)


def _infer_via_shared_memory(
    client: TASocketClient,
    features: tuple[float, ...],
    threshold: float,
    *,
    include_execution_proof: bool,
) -> SecureInferenceDecision:
    buffer_id = 1
    data = struct.pack(f"<{len(features)}f", *features)
    register_shared_memory(client, buffer_id, data)
    try:
        flags = INFER_FLAG_INCLUDE_EXECUTION_PROOF if include_execution_proof else 0
        payload = bytes([INFER_INPUT_BUFFER_REF_TAG, flags]) + struct.pack(
            "<If",
            buffer_id,
            threshold,
        )
        response = client.send_recv(CMD_INFER_RISK, payload)
        return parse_inference_result(response, "CMD_INFER_RISK (buffer-ref) failed")
    finally:
        release_shared_memory(client, buffer_id)


__all__ = [
    "SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE",
    "SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE",
    "SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE",
    "SECURE_INFERENCE_PROTOCOL_PROBE_TRANSPORT_MESSAGE",
    "SECURE_INFERENCE_PROTOCOL_UNAVAILABLE_MESSAGE",
    "SECURE_INFERENCE_STATUS_INVALID_MESSAGE",
    "infer_risk_from_features",
    "infer_risk_from_prompt",
    "infer_risk_from_raw_vector",
    "refresh_prompt_inference_status",
    "refresh_secure_inference_status",
    "register_shared_memory",
    "release_shared_memory",
    "secure_inference_probe_fingerprint",
]
