"""Runtime gating helpers for trusted confirmation policy evaluation."""

from __future__ import annotations

from backend.app.core.config import Settings
from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    ExecutionMode,
    input_origin_for_mode,
    protected_components_for_input_origin,
)
from backend.app.core.types import AttestationState, EndpointTrustLevel, RiskLevel, RiskSource
from backend.app.policy.engine import SecureInferenceDecision, SecureInferenceStatus


def _confirmation_binding_error(status_message: str | None, storage_reason: str | None) -> str:
    if storage_reason and storage_reason != "none":
        return f"Trusted confirmation requires secure runtime storage ready ({storage_reason})"
    if status_message:
        return status_message
    return "Trusted confirmation requires secure runtime storage ready"


def _attestation_runtime_error(
    report_state: AttestationState,
    report_message: str | None,
    consistency_reason: str | None,
) -> str:
    if consistency_reason:
        return consistency_reason
    if report_state != AttestationState.VERIFIED:
        if report_message:
            return f"Trusted runtime attestation is not verified ({report_message})"
        return "Trusted runtime attestation is not verified"
    if report_message:
        return report_message
    return "Trusted runtime attestation does not match live secure runtime status"


def _attested_runtime_mismatch(runtime_status: SecureInferenceStatus) -> bool:
    return runtime_status.attested_consistent is False


def _prompt_inference_blocker(runtime_status: SecureInferenceStatus) -> str | None:
    if not runtime_status.ready:
        return (
            runtime_status.message
            or "Secure inference classifier is enabled, but the protected head is not ready"
        )
    return runtime_status.prompt_probe_blocker


def _requires_verified_attestation(
    settings: Settings,
    report_state: AttestationState,
) -> bool:
    return (
        settings.ta_require_attestation_verification and report_state != AttestationState.VERIFIED
    )


def _attestation_gate_error(
    settings: Settings,
    report_state: AttestationState,
    report_message: str | None,
    runtime_status: SecureInferenceStatus,
) -> str | None:
    if _attested_runtime_mismatch(runtime_status) or _requires_verified_attestation(
        settings,
        report_state,
    ):
        return _attestation_runtime_error(
            report_state,
            report_message,
            runtime_status.attested_consistency_reason,
        )
    return None


def _merge_risk(
    rules_risk: RiskLevel,
    secure_risk: RiskLevel | None,
) -> RiskLevel:
    if rules_risk == RiskLevel.BLOCKED:
        return RiskLevel.BLOCKED
    if rules_risk == RiskLevel.NORMAL and secure_risk == RiskLevel.SENSITIVE:
        return RiskLevel.SENSITIVE
    return rules_risk


def _resolve_risk_source(
    *,
    intent_promoted: bool,
    secure_head_promoted: bool,
) -> RiskSource:
    if intent_promoted and secure_head_promoted:
        return RiskSource.RULES_SECURE_HEAD_AND_ACTION_INTENT
    if secure_head_promoted:
        return RiskSource.RULES_AND_SECURE_HEAD
    if intent_promoted:
        return RiskSource.RULES_AND_ACTION_INTENT
    return RiskSource.RULES


def _should_request_execution_proof(
    settings: Settings,
    *,
    risk_level: RiskLevel,
) -> bool:
    if not settings.require_trusted_confirmation:
        return False
    if settings.endpoint_trust_level != EndpointTrustLevel.LOCAL:
        return True
    return risk_level == RiskLevel.SENSITIVE


def _secure_inference_replay_mismatch(
    initial: SecureInferenceDecision,
    replay: SecureInferenceDecision,
) -> bool:
    return (
        initial.risk_level != replay.risk_level
        or initial.sensitive_score != replay.sensitive_score
        or initial.generation != replay.generation
        or initial.buffer_epoch != replay.buffer_epoch
        or initial.encoder_measurement != replay.encoder_measurement
        or initial.head_measurement != replay.head_measurement
        or initial.execution_binding != replay.execution_binding
        or initial.execution_binding_digest != replay.execution_binding_digest
        or initial.execution_input_hash != replay.execution_input_hash
    )


def _execution_binding(
    runtime_status: SecureInferenceStatus,
    *,
    mode: ExecutionMode,
    input_origin: ExecutionInputOrigin | None = None,
    runtime_generation: int | None = None,
    encoder_measurement: str | None = None,
    head_measurement: str | None = None,
    buffer_epoch: int | None = None,
) -> ExecutionBinding:
    resolved_runtime_generation = (
        runtime_status.generation if runtime_generation is None else runtime_generation
    )
    resolved_encoder_measurement = (
        runtime_status.encoder_measurement if encoder_measurement is None else encoder_measurement
    )
    resolved_head_measurement = (
        runtime_status.head_measurement or runtime_status.measurement
        if head_measurement is None
        else head_measurement
    )
    resolved_runtime_binding_hash = (
        runtime_status.execution_binding_hash or runtime_status.binding_hash
    )
    return ExecutionBinding(
        mode=mode,
        input_origin=input_origin,
        runtime_generation=resolved_runtime_generation,
        runtime_binding_hash=resolved_runtime_binding_hash,
        encoder_measurement=resolved_encoder_measurement,
        head_measurement=resolved_head_measurement,
        encoder_load_epoch=runtime_status.encoder_load_epoch,
        head_load_epoch=runtime_status.head_load_epoch,
        buffer_epoch=buffer_epoch,
        protected_components=protected_components_for_input_origin(
            input_origin or input_origin_for_mode(mode)
        ),
    )
