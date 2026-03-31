"""Secure inference result parsing helpers."""

from __future__ import annotations

import struct

from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    ExecutionMode,
    build_execution_binding_digest,
)
from backend.app.core.types import RiskLevel
from backend.app.policy.engine import SecureInferenceDecision
from backend.app.policy.tee_runtime.protocol import (
    INFER_RESULT_LEN,
    MEASUREMENT_LEN,
    RISK_MAP,
    STATUS_OK,
)

_EXECUTION_INPUT_ORIGINS = {
    0: ExecutionInputOrigin.NONE,
    1: ExecutionInputOrigin.PROMPT,
    2: ExecutionInputOrigin.SHARED_BUFFER,
    3: ExecutionInputOrigin.RAW_VECTOR,
}


def measurement_or_none(raw: bytes) -> str | None:
    return raw.hex() if any(raw) else None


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


def parse_inference_result(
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
