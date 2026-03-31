"""Secure inference runtime status and probe helpers."""

from __future__ import annotations

import struct
from dataclasses import replace

from backend.app.core.execution_binding import ExecutionInputOrigin
from backend.app.policy.engine import (
    SecureInferenceStatus,
    merge_attested_runtime_snapshot,
)
from backend.app.policy.tee_runtime.inference_result import (
    measurement_or_none,
    parse_inference_result,
)
from backend.app.policy.tee_runtime.protocol import (
    CMD_INFER_RISK,
    CMD_INFER_STATUS,
    INFER_INPUT_PROMPT_TAG,
    INFER_RESULT_LEN,
    INFER_STATUS_MIN_LEN,
    MEASUREMENT_LEN,
    STATUS_OK,
)
from backend.app.policy.tee_runtime.transport import (
    TA_CONNECTION_CLOSED_UNEXPECTEDLY_MESSAGE,
    SecureInferenceProbeFingerprint,
    TASocketClient,
)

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
    has_live_runtime_truth = supported
    blocker = _set_recoverable_probe_blocker(
        client,
        fingerprint,
        SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE,
        cache_for_validation=cache_for_validation,
        close_client=not has_live_runtime_truth,
    )
    if not supported:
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
        return _terminal_probe_incompatible_result(client, fingerprint, close_client=False)
    try:
        decision = parse_inference_result(
            response,
            SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE,
        )
    except RuntimeError:
        return _terminal_probe_incompatible_result(client, fingerprint, close_client=False)
    if decision.execution_input_origin != ExecutionInputOrigin.PROMPT:
        return _terminal_probe_incompatible_result(client, fingerprint, close_client=False)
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

    feature_dim, hidden_dim, output_dim = struct.unpack("<III", response[2:14])
    measurement_offsets = _status_measurement_offsets()
    if len(response) < measurement_offsets["reason_len_offset"] + 1:
        return False, SecureInferenceStatus(
            ready=False,
            message=SECURE_INFERENCE_STATUS_INVALID_MESSAGE,
        )
    encoder_measurement_bytes = response[
        measurement_offsets["encoder_measurement_start"] : measurement_offsets[
            "head_measurement_start"
        ]
    ]
    head_measurement_bytes = response[
        measurement_offsets["head_measurement_start"] : measurement_offsets["generation_start"]
    ]
    generation = struct.unpack(
        "<I",
        response[
            measurement_offsets["generation_start"] : measurement_offsets["storage_state_offset"]
        ],
    )[0]
    storage_state_raw = response[measurement_offsets["storage_state_offset"]]
    persisted_generation = struct.unpack(
        "<I",
        response[
            measurement_offsets["persisted_generation_start"] : measurement_offsets[
                "witness_generation_start"
            ]
        ],
    )[0]
    witness_generation = struct.unpack(
        "<I",
        response[
            measurement_offsets["witness_generation_start"] : measurement_offsets[
                "binding_hash_start"
            ]
        ],
    )[0]
    binding_hash = response[
        measurement_offsets["binding_hash_start"] : measurement_offsets[
            "execution_binding_hash_start"
        ]
    ].hex()
    execution_binding_hash = response[
        measurement_offsets["execution_binding_hash_start"] : measurement_offsets[
            "encoder_load_epoch_start"
        ]
    ].hex()
    encoder_load_epoch = struct.unpack(
        "<I",
        response[
            measurement_offsets["encoder_load_epoch_start"] : measurement_offsets[
                "head_load_epoch_start"
            ]
        ],
    )[0]
    head_load_epoch = struct.unpack(
        "<I",
        response[
            measurement_offsets["head_load_epoch_start"] : measurement_offsets["reason_len_offset"]
        ],
    )[0]
    reason_len = response[measurement_offsets["reason_len_offset"]]
    reason_start = measurement_offsets["reason_len_offset"] + 1
    reason_end = reason_start + reason_len
    if len(response) < reason_end:
        return False, SecureInferenceStatus(
            ready=False,
            message=SECURE_INFERENCE_STATUS_INVALID_MESSAGE,
        )

    return True, _build_secure_inference_status(
        ready=bool(response[1]),
        feature_dim=feature_dim,
        hidden_dim=hidden_dim,
        output_dim=output_dim,
        encoder_measurement_bytes=encoder_measurement_bytes,
        head_measurement_bytes=head_measurement_bytes,
        generation=generation,
        storage_state_raw=storage_state_raw,
        persisted_generation=persisted_generation,
        witness_generation=witness_generation,
        binding_hash=binding_hash,
        execution_binding_hash=execution_binding_hash,
        encoder_load_epoch=encoder_load_epoch,
        head_load_epoch=head_load_epoch,
        storage_reason=(response[reason_start:reason_end].decode("utf-8") if reason_len else None),
    )


def _status_measurement_offsets() -> dict[str, int]:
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
    return {
        "encoder_measurement_start": encoder_measurement_start,
        "head_measurement_start": head_measurement_start,
        "generation_start": generation_start,
        "storage_state_offset": storage_state_offset,
        "persisted_generation_start": persisted_generation_start,
        "witness_generation_start": witness_generation_start,
        "binding_hash_start": binding_hash_start,
        "execution_binding_hash_start": execution_binding_hash_start,
        "encoder_load_epoch_start": encoder_load_epoch_start,
        "head_load_epoch_start": head_load_epoch_start,
        "reason_len_offset": reason_len_offset,
    }


def _build_secure_inference_status(
    *,
    ready: bool,
    feature_dim: int,
    hidden_dim: int,
    output_dim: int,
    encoder_measurement_bytes: bytes,
    head_measurement_bytes: bytes,
    generation: int,
    storage_state_raw: int,
    persisted_generation: int,
    witness_generation: int,
    binding_hash: str,
    execution_binding_hash: str,
    encoder_load_epoch: int,
    head_load_epoch: int,
    storage_reason: str | None,
) -> SecureInferenceStatus:
    message: str | None = None if ready else "Protected secure inference pipeline is not ready"
    if not ready and storage_reason and storage_reason != "none":
        message = f"Protected secure inference pipeline is not ready ({storage_reason})"
    return SecureInferenceStatus(
        ready=ready,
        feature_dim=feature_dim or None,
        hidden_dim=hidden_dim or None,
        output_dim=output_dim or None,
        measurement=measurement_or_none(head_measurement_bytes),
        encoder_measurement=measurement_or_none(encoder_measurement_bytes),
        head_measurement=measurement_or_none(head_measurement_bytes),
        generation=generation or None,
        binding_hash=binding_hash,
        execution_binding_hash=execution_binding_hash,
        encoder_load_epoch=encoder_load_epoch or None,
        head_load_epoch=head_load_epoch or None,
        storage_state={0: "uninitialized", 1: "ready", 2: "degraded"}.get(
            storage_state_raw,
            "unknown",
        ),
        storage_reason=storage_reason,
        persisted_generation=persisted_generation or None,
        witness_generation=witness_generation or None,
        message=message,
    )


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
    if probe_blocker is None or not resolved_status.ready:
        return resolved_status
    return replace(
        resolved_status,
        message=probe_blocker,
        prompt_probe_blocker=probe_blocker,
    )
