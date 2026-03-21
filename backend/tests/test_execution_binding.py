"""Tests for canonical execution binding semantics."""

from __future__ import annotations

import pytest

from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    ExecutionMode,
    build_execution_binding_digest,
    canonical_execution_binding_json,
    execution_binding_from_mapping,
    execution_binding_payload,
)


def test_execution_binding_defaults_follow_execution_mode() -> None:
    approval_only = ExecutionBinding(mode=ExecutionMode.APPROVAL_ONLY)
    prompt = ExecutionBinding(mode=ExecutionMode.PROMPT_INFERENCE)
    shared_buffer = ExecutionBinding(
        mode=ExecutionMode.SHARED_BUFFER_INFERENCE,
        buffer_epoch=1,
    )
    raw_vector = ExecutionBinding(mode=ExecutionMode.RAW_VECTOR_INFERENCE)

    assert approval_only.input_origin == ExecutionInputOrigin.NONE
    assert approval_only.protected_components == ()
    assert prompt.input_origin == ExecutionInputOrigin.PROMPT
    assert prompt.protected_components == ("risk_encoder", "risk_head")
    assert shared_buffer.input_origin == ExecutionInputOrigin.SHARED_BUFFER
    assert shared_buffer.protected_components == ("risk_head",)
    assert raw_vector.input_origin == ExecutionInputOrigin.RAW_VECTOR
    assert raw_vector.protected_components == ("risk_head",)


def test_execution_binding_preserves_raw_vector_head_only_semantics() -> None:
    binding = ExecutionBinding(
        mode=ExecutionMode.RAW_VECTOR_INFERENCE,
        runtime_generation=7,
        runtime_binding_hash="ab" * 32,
        encoder_measurement="cd" * 32,
        head_measurement="ef" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
    )

    payload = execution_binding_payload(binding)
    round_trip = execution_binding_from_mapping(payload)

    assert payload["input_origin"] == "raw_vector"
    assert payload["protected_components"] == ["risk_head"]
    assert round_trip == binding
    assert build_execution_binding_digest(round_trip) == build_execution_binding_digest(binding)
    assert canonical_execution_binding_json(round_trip) == canonical_execution_binding_json(binding)


def test_execution_binding_from_mapping_rejects_non_string_components() -> None:
    with pytest.raises(
        RuntimeError,
        match=r"execution_binding\.protected_components items must be strings",
    ):
        execution_binding_from_mapping(
            {
                "mode": "prompt_inference",
                "input_origin": "prompt",
                "protected_components": ["risk_encoder", 1],
            }
        )


def test_execution_binding_rejects_mode_input_origin_mismatch() -> None:
    with pytest.raises(
        RuntimeError,
        match=r"execution_binding\.input_origin does not match execution_binding\.mode",
    ):
        ExecutionBinding(
            mode=ExecutionMode.PROMPT_INFERENCE,
            input_origin=ExecutionInputOrigin.SHARED_BUFFER,
        )


def test_execution_binding_rejects_shared_buffer_without_buffer_epoch() -> None:
    with pytest.raises(
        RuntimeError,
        match="shared-buffer execution_binding requires positive buffer_epoch",
    ):
        ExecutionBinding(
            mode=ExecutionMode.SHARED_BUFFER_INFERENCE,
            runtime_generation=7,
            runtime_binding_hash="ab" * 32,
            encoder_measurement="cd" * 32,
            head_measurement="ef" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
        )


def test_execution_binding_rejects_shared_buffer_zero_buffer_epoch() -> None:
    with pytest.raises(
        RuntimeError,
        match="shared-buffer execution_binding requires positive buffer_epoch",
    ):
        ExecutionBinding(
            mode=ExecutionMode.SHARED_BUFFER_INFERENCE,
            runtime_generation=7,
            runtime_binding_hash="ab" * 32,
            encoder_measurement="cd" * 32,
            head_measurement="ef" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            buffer_epoch=0,
        )


def test_execution_binding_rejects_non_shared_buffer_with_buffer_epoch() -> None:
    with pytest.raises(
        RuntimeError,
        match="raw_vector_inference execution_binding must not carry buffer_epoch",
    ):
        ExecutionBinding(
            mode=ExecutionMode.RAW_VECTOR_INFERENCE,
            runtime_generation=7,
            runtime_binding_hash="ab" * 32,
            encoder_measurement="cd" * 32,
            head_measurement="ef" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            buffer_epoch=6,
        )


def test_execution_binding_from_mapping_rejects_shared_buffer_zero_buffer_epoch() -> None:
    with pytest.raises(
        RuntimeError,
        match="shared-buffer execution_binding requires positive buffer_epoch",
    ):
        execution_binding_from_mapping(
            {
                "mode": "shared_buffer_inference",
                "input_origin": "shared_buffer",
                "protected_components": ["risk_head"],
                "runtime_generation": 7,
                "runtime_binding_hash": "ab" * 32,
                "encoder_measurement": "cd" * 32,
                "head_measurement": "ef" * 32,
                "encoder_load_epoch": 3,
                "head_load_epoch": 4,
                "buffer_epoch": 0,
            }
        )
