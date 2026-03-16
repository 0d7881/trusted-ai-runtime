"""Secure inference helpers for the Secure World runtime."""

from __future__ import annotations

import struct
from dataclasses import replace

from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    ExecutionMode,
    build_execution_binding_digest,
)
from backend.app.core.types import RiskLevel
from backend.app.policy.engine import (
    SecureInferenceDecision,
    SecureInferenceStatus,
    merge_attested_runtime_snapshot,
)
from backend.app.policy.tee_runtime.protocol import (
    CMD_INFER_RISK,
    CMD_INFER_STATUS,
    CMD_REGISTER_SHARED_MEM,
    CMD_RELEASE_SHARED_MEM,
    INFER_FLAG_INCLUDE_EXECUTION_PROOF,
    INFER_INPUT_BUFFER_REF_TAG,
    INFER_INPUT_PROMPT_TAG,
    INFER_INPUT_RAW_VECTOR_TAG,
    INFER_RESULT_LEN,
    INFER_STATUS_MIN_LEN,
    MEASUREMENT_LEN,
    RISK_MAP,
    SHMEM_INPUT,
    STATUS_OK,
)
from backend.app.policy.tee_runtime.transport import (
    TA_CONNECTION_CLOSED_UNEXPECTEDLY_MESSAGE,
    SecureInferenceProbeFingerprint,
    TASocketClient,
)

_EXECUTION_INPUT_ORIGINS = {
    0: ExecutionInputOrigin.NONE,
    1: ExecutionInputOrigin.PROMPT,
    2: ExecutionInputOrigin.SHARED_BUFFER,
    3: ExecutionInputOrigin.RAW_VECTOR,
}
_MAX_RUNTIME_DRIFT_REPROBE_ATTEMPTS = 1
SECURE_INFERENCE_PROTOCOL_UNAVAILABLE_MESSAGE = (
    "Secure inference protocol is not available in the active TA runtime"
)
SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE = (
    "Secure inference protocol is incompatible with the active TA runtime"
)
SECURE_INFERENCE_STATUS_INVALID_MESSAGE = "Secure inference status response is invalid"
SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE = (
    "Protected secure inference pipeline is not ready (protocol probe timed out)"
)
SECURE_INFERENCE_PROTOCOL_PROBE_TRANSPORT_MESSAGE = (
    "Protected secure inference pipeline is not ready (protocol probe transport error)"
)
SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE = (
    "Protected secure inference pipeline is not ready (protocol probe failed)"
)
_PROTOCOL_PROBE_PROMPT = "probe"


def _is_connection_closed_runtime_error(exc: RuntimeError) -> bool:
    return str(exc) == TA_CONNECTION_CLOSED_UNEXPECTEDLY_MESSAGE


def _terminal_probe_incompatible_result(
    client: TASocketClient,
    fingerprint: SecureInferenceProbeFingerprint,
    *,
    close_client: bool,
) -> tuple[str, None]:
    client.set_stable_secure_inference_probe_cache(
        fingerprint,
        SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE,
    )
    if close_client:
        client.close()
    return SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE, None


def _execution_mode_for_input_origin(
    input_origin: ExecutionInputOrigin,
) -> ExecutionMode:
    if input_origin == ExecutionInputOrigin.PROMPT:
        return ExecutionMode.PROMPT_INFERENCE
    if input_origin == ExecutionInputOrigin.SHARED_BUFFER:
        return ExecutionMode.SHARED_BUFFER_INFERENCE
    if input_origin == ExecutionInputOrigin.RAW_VECTOR:
        return ExecutionMode.RAW_VECTOR_INFERENCE
    msg = "Secure inference response has invalid execution input origin"
    raise RuntimeError(msg)


def _measurement_or_none(raw: bytes) -> str | None:
    return raw.hex() if any(raw) else None


def _protocol_probe_payload() -> bytes:
    return (
        bytes([INFER_INPUT_PROMPT_TAG, 0x00])
        + struct.pack("<f", 0.0)
        + _PROTOCOL_PROBE_PROMPT.encode("utf-8")
    )


def secure_inference_probe_fingerprint(
    status: SecureInferenceStatus,
) -> SecureInferenceProbeFingerprint:
    return (
        status.generation,
        status.binding_hash,
        status.execution_binding_hash,
        status.encoder_load_epoch,
        status.head_load_epoch,
        status.storage_state,
        status.storage_reason,
        status.persisted_generation,
        status.witness_generation,
    )


def _set_recoverable_probe_blocker(
    client: TASocketClient,
    fingerprint: SecureInferenceProbeFingerprint,
    blocker: str,
    *,
    cache_for_validation: bool,
    close_client: bool,
) -> str:
    if cache_for_validation:
        client.set_validation_recoverable_secure_inference_probe_cache(fingerprint, blocker)
    if close_client:
        client.close()
    return blocker


def _recoverable_probe_refresh_status(
    status: SecureInferenceStatus,
    blocker: str,
) -> SecureInferenceStatus:
    return replace(status, message=blocker, prompt_probe_blocker=blocker)


def _status_error_probe_result(
    client: TASocketClient,
    fingerprint: SecureInferenceProbeFingerprint,
    *,
    cache_for_validation: bool,
) -> tuple[str, SecureInferenceStatus | None]:
    supported, refreshed_status = refresh_secure_inference_status(client)
    if (
        supported
        and refreshed_status is not None
        and refreshed_status.ready
        and secure_inference_probe_fingerprint(refreshed_status) == fingerprint
    ):
        client.set_stable_secure_inference_probe_cache(
            fingerprint,
            SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE,
        )
        return SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE, refreshed_status
    if not supported and refreshed_status.message != SECURE_INFERENCE_PROTOCOL_UNAVAILABLE_MESSAGE:
        return refreshed_status.message or SECURE_INFERENCE_STATUS_INVALID_MESSAGE, refreshed_status
    has_live_runtime_truth = supported and refreshed_status is not None
    blocker = _set_recoverable_probe_blocker(
        client,
        fingerprint,
        SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE,
        cache_for_validation=cache_for_validation,
        close_client=not has_live_runtime_truth,
    )
    if not supported and refreshed_status is not None:
        return blocker, _recoverable_probe_refresh_status(refreshed_status, blocker)
    return blocker, refreshed_status


def _successful_probe_refresh_result(
    client: TASocketClient,
    fingerprint: SecureInferenceProbeFingerprint,
    refreshed_status: SecureInferenceStatus,
    *,
    use_cached_recoverable_blocker: bool,
    remaining_runtime_drift_reprobe_attempts: int,
) -> tuple[str | None, SecureInferenceStatus]:
    refreshed_fingerprint = secure_inference_probe_fingerprint(refreshed_status)
    if refreshed_status.ready and refreshed_fingerprint != fingerprint:
        if remaining_runtime_drift_reprobe_attempts <= 0:
            blocker = _set_recoverable_probe_blocker(
                client,
                refreshed_fingerprint,
                SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE,
                cache_for_validation=use_cached_recoverable_blocker,
                close_client=False,
            )
            return blocker, _recoverable_probe_refresh_status(refreshed_status, blocker)
        reprobe_blocker, reprobe_status = _protocol_probe_result(
            client,
            refreshed_fingerprint,
            use_cached_recoverable_blocker=False,
            remaining_runtime_drift_reprobe_attempts=remaining_runtime_drift_reprobe_attempts - 1,
        )
        if reprobe_blocker is None:
            assert reprobe_status is not None
            return None, reprobe_status
        if reprobe_status is None:
            return reprobe_blocker, _recoverable_probe_refresh_status(
                refreshed_status,
                reprobe_blocker,
            )
        return reprobe_blocker, reprobe_status
    client.clear_validation_recoverable_secure_inference_probe_cache(fingerprint)
    return None, refreshed_status


def _protocol_probe_result(
    client: TASocketClient,
    fingerprint: SecureInferenceProbeFingerprint,
    *,
    use_cached_recoverable_blocker: bool,
    remaining_runtime_drift_reprobe_attempts: int = _MAX_RUNTIME_DRIFT_REPROBE_ATTEMPTS,
) -> tuple[str | None, SecureInferenceStatus | None]:
    if stable_probe_blocker := client.get_stable_secure_inference_probe_cache(fingerprint):
        return stable_probe_blocker, None
    if use_cached_recoverable_blocker and (
        recoverable_probe_blocker := client.get_validation_recoverable_secure_inference_probe_cache(
            fingerprint
        )
    ):
        return recoverable_probe_blocker, None

    try:
        response = client.send_recv(CMD_INFER_RISK, _protocol_probe_payload())
    except TimeoutError:
        return (
            _set_recoverable_probe_blocker(
                client,
                fingerprint,
                SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE,
                cache_for_validation=use_cached_recoverable_blocker,
                close_client=True,
            ),
            None,
        )
    except OSError:
        return (
            _set_recoverable_probe_blocker(
                client,
                fingerprint,
                SECURE_INFERENCE_PROTOCOL_PROBE_TRANSPORT_MESSAGE,
                cache_for_validation=use_cached_recoverable_blocker,
                close_client=True,
            ),
            None,
        )
    except RuntimeError as exc:
        if _is_connection_closed_runtime_error(exc):
            return (
                _set_recoverable_probe_blocker(
                    client,
                    fingerprint,
                    SECURE_INFERENCE_PROTOCOL_PROBE_TRANSPORT_MESSAGE,
                    cache_for_validation=use_cached_recoverable_blocker,
                    close_client=True,
                ),
                None,
            )
        return _terminal_probe_incompatible_result(client, fingerprint, close_client=True)

    if len(response) < 1:
        return _terminal_probe_incompatible_result(client, fingerprint, close_client=True)
    if response[0] != STATUS_OK:
        return _status_error_probe_result(
            client,
            fingerprint,
            cache_for_validation=use_cached_recoverable_blocker,
        )
    if len(response) < INFER_RESULT_LEN:
        client.set_stable_secure_inference_probe_cache(
            fingerprint,
            SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE,
        )
        return SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE, None
    try:
        decision = _parse_inference_result(response, SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE)
    except RuntimeError:
        client.set_stable_secure_inference_probe_cache(
            fingerprint,
            SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE,
        )
        return SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE, None
    if decision.execution_input_origin != ExecutionInputOrigin.PROMPT:
        client.set_stable_secure_inference_probe_cache(
            fingerprint,
            SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE,
        )
        return SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE, None
    supported, refreshed_status = refresh_secure_inference_status(client)
    if not supported:
        if refreshed_status.message != SECURE_INFERENCE_PROTOCOL_UNAVAILABLE_MESSAGE:
            return (
                refreshed_status.message or SECURE_INFERENCE_STATUS_INVALID_MESSAGE,
                refreshed_status,
            )
        blocker = _set_recoverable_probe_blocker(
            client,
            fingerprint,
            SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE,
            cache_for_validation=use_cached_recoverable_blocker,
            close_client=False,
        )
        return blocker, _recoverable_probe_refresh_status(refreshed_status, blocker)
    return _successful_probe_refresh_result(
        client,
        fingerprint,
        refreshed_status,
        use_cached_recoverable_blocker=use_cached_recoverable_blocker,
        remaining_runtime_drift_reprobe_attempts=remaining_runtime_drift_reprobe_attempts,
    )


def refresh_secure_inference_status(
    client: TASocketClient,
) -> tuple[bool, SecureInferenceStatus]:
    """Read the secure inference readiness snapshot from the runtime."""
    try:
        response = client.send_recv(CMD_INFER_STATUS, b"")
    except OSError:
        client.close()
        return False, SecureInferenceStatus(
            ready=False,
            message=SECURE_INFERENCE_PROTOCOL_UNAVAILABLE_MESSAGE,
        )
    except RuntimeError as exc:
        client.close()
        status_message = SECURE_INFERENCE_STATUS_INVALID_MESSAGE
        if _is_connection_closed_runtime_error(exc):
            status_message = SECURE_INFERENCE_PROTOCOL_UNAVAILABLE_MESSAGE
        return False, SecureInferenceStatus(
            ready=False,
            message=status_message,
        )

    if len(response) < INFER_STATUS_MIN_LEN or response[0] != STATUS_OK:
        return False, SecureInferenceStatus(
            ready=False,
            message=SECURE_INFERENCE_STATUS_INVALID_MESSAGE,
        )

    ready = bool(response[1])
    feature_dim, hidden_dim, output_dim = struct.unpack("<III", response[2:14])
    encoder_measurement_start = 14
    head_measurement_start = encoder_measurement_start + MEASUREMENT_LEN
    generation_start = head_measurement_start + MEASUREMENT_LEN
    storage_state_offset = generation_start + 4
    persisted_generation_start = storage_state_offset + 1
    witness_generation_start = persisted_generation_start + 4
    binding_hash_start = witness_generation_start + 4
    execution_binding_hash_start = binding_hash_start + MEASUREMENT_LEN
    encoder_load_epoch_start = execution_binding_hash_start + MEASUREMENT_LEN
    head_load_epoch_start = encoder_load_epoch_start + 4
    reason_len_offset = head_load_epoch_start + 4
    encoder_measurement_bytes = response[encoder_measurement_start:head_measurement_start]
    head_measurement_bytes = response[head_measurement_start:generation_start]
    generation = struct.unpack("<I", response[generation_start:storage_state_offset])[0]
    storage_state_raw = response[storage_state_offset]
    persisted_generation = struct.unpack(
        "<I",
        response[persisted_generation_start:witness_generation_start],
    )[0]
    witness_generation = struct.unpack(
        "<I",
        response[witness_generation_start:binding_hash_start],
    )[0]
    binding_hash = response[binding_hash_start:execution_binding_hash_start].hex()
    execution_binding_hash = response[execution_binding_hash_start:encoder_load_epoch_start].hex()
    encoder_load_epoch = struct.unpack(
        "<I",
        response[encoder_load_epoch_start:head_load_epoch_start],
    )[0]
    head_load_epoch = struct.unpack(
        "<I",
        response[head_load_epoch_start:reason_len_offset],
    )[0]
    reason_len = response[reason_len_offset]
    reason_start = reason_len_offset + 1
    reason_end = reason_start + reason_len
    if len(response) < reason_end:
        return False, SecureInferenceStatus(
            ready=False,
            message=SECURE_INFERENCE_STATUS_INVALID_MESSAGE,
        )

    encoder_measurement = _measurement_or_none(encoder_measurement_bytes)
    head_measurement = _measurement_or_none(head_measurement_bytes)
    storage_state = {0: "uninitialized", 1: "ready", 2: "degraded"}.get(
        storage_state_raw,
        "unknown",
    )
    storage_reason = response[reason_start:reason_end].decode("utf-8") if reason_len else None
    message: str | None = None if ready else "Protected secure inference pipeline is not ready"
    if not ready and storage_reason and storage_reason != "none":
        message = f"Protected secure inference pipeline is not ready ({storage_reason})"
    status = SecureInferenceStatus(
        ready=ready,
        feature_dim=feature_dim or None,
        hidden_dim=hidden_dim or None,
        output_dim=output_dim or None,
        measurement=head_measurement,
        encoder_measurement=encoder_measurement,
        head_measurement=head_measurement,
        generation=generation or None,
        binding_hash=binding_hash,
        execution_binding_hash=execution_binding_hash,
        encoder_load_epoch=encoder_load_epoch or None,
        head_load_epoch=head_load_epoch or None,
        storage_state=storage_state,
        storage_reason=storage_reason,
        persisted_generation=persisted_generation or None,
        witness_generation=witness_generation or None,
        message=message,
    )
    return True, status


def refresh_prompt_inference_status(
    client: TASocketClient,
    status: SecureInferenceStatus,
    *,
    use_cached_recoverable_blocker: bool,
) -> SecureInferenceStatus:
    """Return one prompt-path status view for the current runtime fingerprint."""
    if not status.ready:
        return status
    probe_blocker, refreshed_status = _protocol_probe_result(
        client,
        secure_inference_probe_fingerprint(status),
        use_cached_recoverable_blocker=use_cached_recoverable_blocker,
    )
    resolved_status = (
        merge_attested_runtime_snapshot(refreshed_status, status.attested)
        if refreshed_status is not None
        else status
    )
    if probe_blocker is None:
        return resolved_status
    if not resolved_status.ready:
        return resolved_status
    return replace(
        resolved_status,
        message=probe_blocker,
        prompt_probe_blocker=probe_blocker,
    )


def infer_risk_from_features(
    client: TASocketClient,
    features: tuple[float, ...],
    threshold: float,
    *,
    include_execution_proof: bool = False,
) -> SecureInferenceDecision:
    """Run the protected risk head on Normal World feature vectors.

    Always uses shared-memory path: register → bind → consume → infer → zeroize.
    """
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
    return _parse_inference_result(response, "CMD_INFER_RISK (raw-vector) failed")


def infer_risk_from_prompt(
    client: TASocketClient,
    prompt: str,
    threshold: float,
    *,
    include_execution_proof: bool = False,
) -> SecureInferenceDecision:
    """Run the protected tokenizer+encoder+head pipeline on the raw prompt."""
    flags = INFER_FLAG_INCLUDE_EXECUTION_PROOF if include_execution_proof else 0
    payload = (
        bytes([INFER_INPUT_PROMPT_TAG, flags])
        + struct.pack("<f", threshold)
        + prompt.encode("utf-8")
    )
    response = client.send_recv(CMD_INFER_RISK, payload)
    return _parse_inference_result(response, "CMD_INFER_RISK (prompt) failed")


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
            "<If", buffer_id, threshold
        )
        response = client.send_recv(CMD_INFER_RISK, payload)
        result = _parse_inference_result(response, "CMD_INFER_RISK (buffer-ref) failed")
        return result
    finally:
        release_shared_memory(client, buffer_id)


def _parse_inference_result(
    response: bytes,
    error_message: str,
) -> SecureInferenceDecision:
    if len(response) < INFER_RESULT_LEN or response[0] != STATUS_OK:
        raise RuntimeError(error_message)

    generation_start = 6 + MEASUREMENT_LEN * 2
    buffer_epoch_start = generation_start + 4
    execution_input_origin_offset = buffer_epoch_start + 4
    execution_runtime_binding_hash_start = execution_input_origin_offset + 1
    encoder_load_epoch_start = execution_runtime_binding_hash_start + MEASUREMENT_LEN
    head_load_epoch_start = encoder_load_epoch_start + 4
    execution_binding_digest_start = head_load_epoch_start + 4
    execution_input_hash_start = execution_binding_digest_start + MEASUREMENT_LEN
    execution_proof_start = execution_input_hash_start + MEASUREMENT_LEN
    buffer_epoch_raw = struct.unpack(
        "<I",
        response[buffer_epoch_start:execution_input_origin_offset],
    )[0]
    buffer_epoch = buffer_epoch_raw or None
    execution_input_origin = _EXECUTION_INPUT_ORIGINS.get(response[execution_input_origin_offset])
    if execution_input_origin is None:
        msg = "Secure inference response has invalid execution input origin"
        raise RuntimeError(msg)
    execution_binding = ExecutionBinding(
        mode=_execution_mode_for_input_origin(execution_input_origin),
        input_origin=execution_input_origin,
        runtime_generation=struct.unpack("<I", response[generation_start:buffer_epoch_start])[0],
        runtime_binding_hash=response[
            execution_runtime_binding_hash_start:encoder_load_epoch_start
        ].hex(),
        encoder_measurement=response[6 : 6 + MEASUREMENT_LEN].hex(),
        head_measurement=response[6 + MEASUREMENT_LEN : 6 + MEASUREMENT_LEN * 2].hex(),
        encoder_load_epoch=struct.unpack(
            "<I",
            response[encoder_load_epoch_start:head_load_epoch_start],
        )[0],
        head_load_epoch=struct.unpack(
            "<I",
            response[head_load_epoch_start:execution_binding_digest_start],
        )[0],
        buffer_epoch=buffer_epoch,
    )
    execution_binding_digest = response[
        execution_binding_digest_start:execution_input_hash_start
    ].hex()
    if build_execution_binding_digest(execution_binding) != execution_binding_digest:
        msg = "Secure inference response returned inconsistent execution binding digest"
        raise RuntimeError(msg)
    execution_proof = response[execution_proof_start:INFER_RESULT_LEN]
    generation = struct.unpack("<I", response[generation_start:buffer_epoch_start])[0]

    return SecureInferenceDecision(
        risk_level=RISK_MAP.get(response[1], RiskLevel.NORMAL),
        sensitive_score=struct.unpack("<f", response[2:6])[0],
        measurement=response[6 + MEASUREMENT_LEN : 6 + MEASUREMENT_LEN * 2].hex(),
        encoder_measurement=response[6 : 6 + MEASUREMENT_LEN].hex(),
        head_measurement=response[6 + MEASUREMENT_LEN : 6 + MEASUREMENT_LEN * 2].hex(),
        generation=generation,
        buffer_zeroized=buffer_epoch is not None,
        buffer_epoch=buffer_epoch,
        execution_input_origin=execution_input_origin,
        execution_binding=execution_binding,
        execution_binding_digest=execution_binding_digest,
        execution_input_hash=response[execution_input_hash_start:execution_proof_start].hex(),
        execution_proof=execution_proof.hex() if any(execution_proof) else None,
    )
