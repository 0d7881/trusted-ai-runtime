"""Shared runtime evidence models."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum


class ExecutionMode(StrEnum):
    APPROVAL_ONLY = "approval_only"
    PROMPT_INFERENCE = "prompt_inference"
    SHARED_BUFFER_INFERENCE = "shared_buffer_inference"
    RAW_VECTOR_INFERENCE = "raw_vector_inference"


class ExecutionInputOrigin(StrEnum):
    NONE = "none"
    PROMPT = "prompt"
    SHARED_BUFFER = "shared_buffer"
    RAW_VECTOR = "raw_vector"


def input_origin_for_mode(mode: ExecutionMode) -> ExecutionInputOrigin:
    if mode == ExecutionMode.APPROVAL_ONLY:
        return ExecutionInputOrigin.NONE
    if mode == ExecutionMode.SHARED_BUFFER_INFERENCE:
        return ExecutionInputOrigin.SHARED_BUFFER
    if mode == ExecutionMode.RAW_VECTOR_INFERENCE:
        return ExecutionInputOrigin.RAW_VECTOR
    return ExecutionInputOrigin.PROMPT


def protected_components_for_input_origin(
    input_origin: ExecutionInputOrigin,
) -> tuple[str, ...]:
    if input_origin == ExecutionInputOrigin.NONE:
        return ()
    if input_origin in (
        ExecutionInputOrigin.SHARED_BUFFER,
        ExecutionInputOrigin.RAW_VECTOR,
    ):
        return ("risk_head",)
    return ("risk_encoder", "risk_head")


def validate_execution_binding_contract(execution_binding: ExecutionBinding) -> None:
    expected_input_origin = input_origin_for_mode(execution_binding.mode)
    if execution_binding.input_origin != expected_input_origin:
        msg = "execution_binding.input_origin does not match execution_binding.mode"
        raise RuntimeError(msg)

    expected_components = protected_components_for_input_origin(expected_input_origin)
    if execution_binding.protected_components != expected_components:
        msg = "execution_binding.protected_components does not match canonical execution semantics"
        raise RuntimeError(msg)

    if execution_binding.mode == ExecutionMode.SHARED_BUFFER_INFERENCE:
        if execution_binding.buffer_epoch is None or execution_binding.buffer_epoch <= 0:
            msg = "shared-buffer execution_binding requires positive buffer_epoch"
            raise RuntimeError(msg)
        return

    if execution_binding.buffer_epoch is not None:
        msg = f"{execution_binding.mode.value} execution_binding must not carry buffer_epoch"
        raise RuntimeError(msg)


@dataclass(frozen=True)
class ExecutionBinding:
    mode: ExecutionMode
    input_origin: ExecutionInputOrigin | None = None
    runtime_generation: int | None = None
    runtime_binding_hash: str | None = None
    encoder_measurement: str | None = None
    head_measurement: str | None = None
    encoder_load_epoch: int | None = None
    head_load_epoch: int | None = None
    buffer_epoch: int | None = None
    protected_components: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        resolved_input_origin = self.input_origin
        if resolved_input_origin is None:
            resolved_input_origin = input_origin_for_mode(self.mode)
        object.__setattr__(self, "input_origin", resolved_input_origin)
        resolved_protected_components = self.protected_components
        if resolved_protected_components is None:
            resolved_protected_components = protected_components_for_input_origin(
                resolved_input_origin
            )
        else:
            resolved_protected_components = tuple(resolved_protected_components)
        object.__setattr__(self, "protected_components", resolved_protected_components)
        validate_execution_binding_contract(self)


@dataclass(frozen=True)
class ProtectedComputeWitness:
    input_origin: ExecutionInputOrigin = ExecutionInputOrigin.NONE
    runtime_generation: int | None = None
    runtime_binding_hash: str | None = None
    encoder_measurement: str | None = None
    head_measurement: str | None = None
    encoder_load_epoch: int | None = None
    head_load_epoch: int | None = None
    buffer_epoch: int | None = None

    @classmethod
    def from_runtime(
        cls,
        *,
        input_origin: ExecutionInputOrigin = ExecutionInputOrigin.NONE,
        runtime_generation: int | None,
        runtime_binding_hash: str | None,
        encoder_measurement: str | None,
        head_measurement: str | None,
        encoder_load_epoch: int | None,
        head_load_epoch: int | None,
        buffer_epoch: int | None = None,
    ) -> ProtectedComputeWitness | None:
        if all(
            value is None
            for value in (
                runtime_generation,
                runtime_binding_hash,
                encoder_measurement,
                head_measurement,
                encoder_load_epoch,
                head_load_epoch,
                buffer_epoch,
            )
        ):
            return None
        return cls(
            input_origin=input_origin,
            runtime_generation=runtime_generation,
            runtime_binding_hash=runtime_binding_hash,
            encoder_measurement=encoder_measurement,
            head_measurement=head_measurement,
            encoder_load_epoch=encoder_load_epoch,
            head_load_epoch=head_load_epoch,
            buffer_epoch=buffer_epoch,
        )

    @classmethod
    def from_execution_binding(
        cls,
        execution_binding: ExecutionBinding | None,
    ) -> ProtectedComputeWitness | None:
        if execution_binding is None:
            return None
        return cls(
            input_origin=execution_binding.input_origin or ExecutionInputOrigin.NONE,
            runtime_generation=execution_binding.runtime_generation,
            runtime_binding_hash=execution_binding.runtime_binding_hash,
            encoder_measurement=execution_binding.encoder_measurement,
            head_measurement=execution_binding.head_measurement,
            encoder_load_epoch=execution_binding.encoder_load_epoch,
            head_load_epoch=execution_binding.head_load_epoch,
            buffer_epoch=execution_binding.buffer_epoch,
        )


def execution_binding_payload(execution_binding: ExecutionBinding) -> dict[str, object]:
    resolved_input_origin = execution_binding.input_origin or input_origin_for_mode(
        execution_binding.mode
    )
    return {
        "mode": execution_binding.mode.value,
        "input_origin": resolved_input_origin.value,
        "protected_components": list(execution_binding.protected_components or ()),
        "runtime_generation": execution_binding.runtime_generation,
        "runtime_binding_hash": execution_binding.runtime_binding_hash,
        "encoder_measurement": execution_binding.encoder_measurement,
        "head_measurement": execution_binding.head_measurement,
        "encoder_load_epoch": execution_binding.encoder_load_epoch,
        "head_load_epoch": execution_binding.head_load_epoch,
        "buffer_epoch": execution_binding.buffer_epoch,
    }


def canonical_execution_binding_json(execution_binding: ExecutionBinding) -> str:
    return json.dumps(
        execution_binding_payload(execution_binding),
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )


def build_execution_binding_digest(execution_binding: ExecutionBinding) -> str:
    payload = canonical_execution_binding_json(execution_binding).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def execution_binding_from_mapping(payload: Mapping[str, object]) -> ExecutionBinding:
    mode_raw = payload.get("mode")
    if not isinstance(mode_raw, str):
        msg = "execution_binding.mode must be a string"
        raise RuntimeError(msg)
    mode = ExecutionMode(mode_raw)
    input_origin = _optional_input_origin(
        payload.get("input_origin"),
        mode=mode,
    )
    return ExecutionBinding(
        mode=mode,
        input_origin=input_origin,
        protected_components=_protected_components(
            payload.get("protected_components"),
            mode=mode,
            input_origin=input_origin,
        ),
        runtime_generation=_optional_int(
            payload.get("runtime_generation"),
            field_name="runtime_generation",
        ),
        runtime_binding_hash=_optional_str(
            payload.get("runtime_binding_hash"),
            field_name="runtime_binding_hash",
        ),
        encoder_measurement=_optional_str(
            payload.get("encoder_measurement"),
            field_name="encoder_measurement",
        ),
        head_measurement=_optional_str(
            payload.get("head_measurement"),
            field_name="head_measurement",
        ),
        encoder_load_epoch=_optional_int(
            payload.get("encoder_load_epoch"),
            field_name="encoder_load_epoch",
        ),
        head_load_epoch=_optional_int(
            payload.get("head_load_epoch"),
            field_name="head_load_epoch",
        ),
        buffer_epoch=_optional_int(payload.get("buffer_epoch"), field_name="buffer_epoch"),
    )


def _optional_int(value: object, *, field_name: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    msg = f"execution_binding.{field_name} must be an integer or null"
    raise RuntimeError(msg)


def _optional_str(value: object, *, field_name: str) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    msg = f"execution_binding.{field_name} must be a string or null"
    raise RuntimeError(msg)


def _protected_components(
    value: object,
    *,
    mode: ExecutionMode,
    input_origin: ExecutionInputOrigin,
) -> tuple[str, ...]:
    if value is None:
        return protected_components_for_input_origin(input_origin)
    if not isinstance(value, (list, tuple)):
        msg = "execution_binding.protected_components must be an array or null"
        raise RuntimeError(msg)
    if not all(isinstance(component, str) for component in value):
        msg = "execution_binding.protected_components items must be strings"
        raise RuntimeError(msg)
    return tuple(value)


def _optional_input_origin(
    value: object,
    *,
    mode: ExecutionMode,
) -> ExecutionInputOrigin:
    if value is None:
        return input_origin_for_mode(mode)
    if isinstance(value, str):
        return ExecutionInputOrigin(value)
    msg = "execution_binding.input_origin must be a string or null"
    raise RuntimeError(msg)
