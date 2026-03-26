"""Policy evaluation helpers for trusted confirmation."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from backend.app.core.action_intent import ActionIntent, IntentAdjudication, IntentBinding
from backend.app.core.config import Settings
from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    ExecutionMode,
    ProtectedComputeWitness,
    build_execution_binding_digest,
)
from backend.app.core.types import (
    EndpointTrustLevel,
    RiskLevel,
    RiskSource,
    RouteDecision,
)
from backend.app.policy.engine import (
    AttestationReport,
    PolicyEngine,
    SecureInferenceDecision,
    SecureInferenceStatus,
)
from backend.app.service.action_intent import resolve_trusted_intent_material
from backend.app.service.confirmation_policy_runtime import (
    _attestation_gate_error,
    _confirmation_binding_error,
    _execution_binding,
    _merge_risk,
    _prompt_inference_blocker,
    _resolve_risk_source,
    _secure_inference_replay_mismatch,
    _should_request_execution_proof,
)


class SecureInferenceUnavailableError(RuntimeError):
    """Raised when secure inference is required but unavailable."""


@dataclass(frozen=True)
class PolicyEvaluation:
    """Consolidated routing and confirmation decision."""

    risk_level: RiskLevel
    route: RouteDecision
    confirmation_required: bool
    secure_inference_applied: bool = False
    secure_inference_label: RiskLevel | None = None
    secure_inference_score: float | None = None
    risk_source: RiskSource = RiskSource.RULES
    secure_inference_encoder_measurement: str | None = None
    secure_inference_head_measurement: str | None = None
    secure_inference_generation: int | None = None
    approval_generation: int | None = None
    runtime_binding_hash: str | None = None
    execution_binding: ExecutionBinding | None = None
    execution_binding_digest: str | None = None
    execution_input_hash: str | None = None
    execution_proof: str | None = None
    protected_compute_witness: ProtectedComputeWitness | None = None
    intent_binding: IntentBinding | None = None
    intent_adjudication: IntentAdjudication | None = None
    intent_adjudication_digest: str | None = None


@dataclass
class _PolicyRuntimeState:
    risk_level: RiskLevel
    confirmation_capable: bool
    intent_promoted: bool = False
    secure_inference_applied: bool = False
    secure_inference_label: RiskLevel | None = None
    secure_inference_score: float | None = None
    secure_inference_encoder_measurement: str | None = None
    secure_inference_head_measurement: str | None = None
    secure_inference_generation: int | None = None
    approval_generation: int | None = None
    runtime_binding_hash: str | None = None
    execution_binding: ExecutionBinding | None = None
    execution_binding_digest: str | None = None
    execution_input_hash: str | None = None
    execution_proof: str | None = None
    protected_compute_witness: ProtectedComputeWitness | None = None
    secure_decision: SecureInferenceDecision | None = None
    runtime_status: SecureInferenceStatus | None = None
    attestation_report: AttestationReport | None = None
    risk_source: RiskSource = RiskSource.RULES
    intent_binding: IntentBinding | None = None
    intent_adjudication: IntentAdjudication | None = None
    intent_adjudication_digest: str | None = None


def _initial_policy_runtime_state(
    classification_risk: RiskLevel,
    *,
    confirmation_capable: bool,
    intent_binding: IntentBinding | None,
    intent_adjudication: IntentAdjudication | None,
    intent_adjudication_digest: str | None,
) -> _PolicyRuntimeState:
    risk_level = classification_risk
    intent_promoted = False
    if (
        risk_level == RiskLevel.NORMAL
        and intent_adjudication is not None
        and intent_adjudication.intent_risk == RiskLevel.SENSITIVE
    ):
        risk_level = RiskLevel.SENSITIVE
        intent_promoted = True
    return _PolicyRuntimeState(
        risk_level=risk_level,
        confirmation_capable=confirmation_capable,
        intent_promoted=intent_promoted,
        intent_binding=intent_binding,
        intent_adjudication=intent_adjudication,
        intent_adjudication_digest=intent_adjudication_digest,
    )


def _refresh_runtime_gate_state(
    state: _PolicyRuntimeState,
    engine: PolicyEngine,
    *,
    prompt_path: bool = False,
) -> None:
    state.runtime_status = (
        engine.get_prompt_inference_status()
        if prompt_path
        else engine.get_secure_inference_status()
    )
    state.attestation_report = engine.get_attestation_report()
    state.approval_generation = state.runtime_status.generation
    state.runtime_binding_hash = state.runtime_status.binding_hash


def _require_confirmation_runtime_gate(
    state: _PolicyRuntimeState,
    settings: Settings,
    engine: PolicyEngine,
    *,
    prompt_path: bool = False,
) -> None:
    if prompt_path:
        _refresh_runtime_gate_state(state, engine, prompt_path=True)
    elif state.runtime_status is None:
        state.runtime_status = engine.get_secure_inference_status()
    assert state.runtime_status is not None
    state.attestation_report = engine.get_attestation_report()
    if state.approval_generation is None:
        state.approval_generation = state.runtime_status.generation
    state.runtime_binding_hash = state.runtime_status.binding_hash
    assert state.attestation_report is not None
    attestation_error = _attestation_gate_error(
        settings,
        state.attestation_report.state,
        state.attestation_report.message,
        state.runtime_status,
    )
    if attestation_error:
        raise SecureInferenceUnavailableError(attestation_error)
    if prompt_path and (prompt_blocker := _prompt_inference_blocker(state.runtime_status)):
        raise SecureInferenceUnavailableError(prompt_blocker)
    if state.runtime_status.storage_state != "ready":
        raise SecureInferenceUnavailableError(
            _confirmation_binding_error(
                state.runtime_status.message,
                state.runtime_status.storage_reason,
            )
        )
    if not state.runtime_binding_hash:
        msg = "Trusted confirmation requires a secure runtime binding hash"
        raise SecureInferenceUnavailableError(msg)


def _prime_approval_only_binding(
    state: _PolicyRuntimeState,
    engine: PolicyEngine,
) -> None:
    if not state.confirmation_capable:
        return
    _refresh_runtime_gate_state(state, engine)
    assert state.runtime_status is not None
    state.execution_binding = _execution_binding(
        state.runtime_status,
        mode=ExecutionMode.APPROVAL_ONLY,
        input_origin=ExecutionInputOrigin.NONE,
    )
    state.protected_compute_witness = ProtectedComputeWitness.from_execution_binding(
        state.execution_binding
    )


def _record_secure_inference_decision(
    state: _PolicyRuntimeState,
    decision: SecureInferenceDecision,
    *,
    authoritative_execution_binding: ExecutionBinding | None,
) -> None:
    if authoritative_execution_binding is None:
        msg = "Secure inference did not return canonical execution binding evidence"
        raise RuntimeError(msg)
    execution_binding_digest = decision.execution_binding_digest
    if execution_binding_digest is None:
        msg = "Secure inference did not return execution binding digest"
        raise RuntimeError(msg)
    if build_execution_binding_digest(authoritative_execution_binding) != execution_binding_digest:
        msg = "Secure inference returned inconsistent execution binding digest"
        raise RuntimeError(msg)
    if decision.execution_input_origin is not None and (
        decision.execution_input_origin != authoritative_execution_binding.input_origin
    ):
        msg = "Secure inference returned inconsistent execution input origin"
        raise RuntimeError(msg)
    if decision.buffer_epoch != authoritative_execution_binding.buffer_epoch:
        msg = "Secure inference returned inconsistent buffer epoch evidence"
        raise RuntimeError(msg)
    state.secure_inference_label = decision.risk_level
    state.secure_inference_score = decision.sensitive_score
    state.secure_inference_head_measurement = authoritative_execution_binding.head_measurement
    state.secure_inference_generation = authoritative_execution_binding.runtime_generation
    state.secure_inference_encoder_measurement = authoritative_execution_binding.encoder_measurement
    state.approval_generation = (
        state.runtime_status.generation
        if state.runtime_status is not None and state.secure_inference_generation is None
        else state.secure_inference_generation
    )
    state.execution_binding = authoritative_execution_binding
    state.execution_binding_digest = execution_binding_digest
    state.execution_input_hash = decision.execution_input_hash
    state.execution_proof = decision.execution_proof
    state.protected_compute_witness = ProtectedComputeWitness.from_execution_binding(
        authoritative_execution_binding
    )


def _refresh_secure_inference_runtime(
    state: _PolicyRuntimeState,
    settings: Settings,
    engine: PolicyEngine,
    *,
    prompt_path: bool,
) -> None:
    _refresh_runtime_gate_state(state, engine, prompt_path=prompt_path)
    assert state.runtime_status is not None
    assert state.attestation_report is not None
    attestation_error = _attestation_gate_error(
        settings,
        state.attestation_report.state,
        state.attestation_report.message,
        state.runtime_status,
    )
    if attestation_error:
        raise SecureInferenceUnavailableError(attestation_error)
    if prompt_path and (prompt_blocker := _prompt_inference_blocker(state.runtime_status)):
        raise SecureInferenceUnavailableError(prompt_blocker)


def _apply_prompt_secure_inference(
    state: _PolicyRuntimeState,
    prompt: str,
    settings: Settings,
    engine: PolicyEngine,
    *,
    classification_risk: RiskLevel,
    apply_secure_decision: Callable[[SecureInferenceDecision], None],
) -> None:
    if state.risk_level == RiskLevel.BLOCKED or not settings.enable_secure_inference_classifier:
        state.risk_source = _resolve_risk_source(
            intent_promoted=state.intent_promoted,
            secure_head_promoted=False,
        )
        _prime_approval_only_binding(state, engine)
        return
    if not engine.supports_secure_inference():
        runtime_status = engine.get_secure_inference_status()
        msg = runtime_status.message or (
            "Secure inference classifier is enabled, but the active engine does not support it"
        )
        raise SecureInferenceUnavailableError(msg)
    _refresh_secure_inference_runtime(
        state,
        settings,
        engine,
        prompt_path=True,
    )
    secure_decision = engine.infer_risk_from_prompt(
        prompt,
        settings.secure_inference_threshold,
        include_execution_proof=_should_request_execution_proof(
            settings,
            risk_level=state.risk_level,
        ),
        prechecked_status=state.runtime_status,
    )
    state.secure_decision = secure_decision
    state.secure_inference_applied = True
    apply_secure_decision(secure_decision)
    _refresh_secure_inference_runtime(
        state,
        settings,
        engine,
        prompt_path=state.execution_proof is not None,
    )
    secure_head_promoted = (
        classification_risk == RiskLevel.NORMAL
        and secure_decision.risk_level == RiskLevel.SENSITIVE
    )
    state.risk_level = _merge_risk(
        state.risk_level,
        secure_decision.risk_level,
    )
    state.risk_source = _resolve_risk_source(
        intent_promoted=state.intent_promoted,
        secure_head_promoted=secure_head_promoted,
    )


def _ensure_confirmation_binding_runtime(
    state: _PolicyRuntimeState,
    prompt: str,
    settings: Settings,
    engine: PolicyEngine,
    apply_secure_decision: Callable[[SecureInferenceDecision], None],
) -> None:
    _require_confirmation_runtime_gate(state, settings, engine)
    if (
        state.secure_inference_applied
        and state.secure_decision is not None
        and state.execution_proof is None
    ):
        replay_runtime_status = engine.get_prompt_inference_status()
        if replay_prompt_blocker := _prompt_inference_blocker(replay_runtime_status):
            raise SecureInferenceUnavailableError(replay_prompt_blocker)
        replay_decision = engine.infer_risk_from_prompt(
            prompt,
            settings.secure_inference_threshold,
            include_execution_proof=True,
            prechecked_status=replay_runtime_status,
        )
        if replay_decision.execution_proof is None or _secure_inference_replay_mismatch(
            state.secure_decision,
            replay_decision,
        ):
            msg = "Secure inference proof replay returned inconsistent confirmation evidence"
            raise SecureInferenceUnavailableError(msg)
        state.secure_decision = replay_decision
        apply_secure_decision(replay_decision)
        _require_confirmation_runtime_gate(
            state,
            settings,
            engine,
            prompt_path=True,
        )
    assert state.runtime_status is not None
    if state.execution_binding is None:
        state.execution_binding = _execution_binding(
            state.runtime_status,
            mode=ExecutionMode.APPROVAL_ONLY,
            input_origin=ExecutionInputOrigin.NONE,
        )
    if state.protected_compute_witness is None:
        state.protected_compute_witness = ProtectedComputeWitness.from_execution_binding(
            state.execution_binding
        )


def _build_policy_evaluation(
    state: _PolicyRuntimeState,
    *,
    route: RouteDecision,
    confirmation_required: bool,
) -> PolicyEvaluation:
    return PolicyEvaluation(
        risk_level=state.risk_level,
        route=route,
        confirmation_required=confirmation_required,
        secure_inference_applied=state.secure_inference_applied,
        secure_inference_label=state.secure_inference_label,
        secure_inference_score=state.secure_inference_score,
        risk_source=state.risk_source,
        secure_inference_encoder_measurement=state.secure_inference_encoder_measurement,
        secure_inference_head_measurement=state.secure_inference_head_measurement,
        secure_inference_generation=state.secure_inference_generation,
        approval_generation=state.approval_generation,
        runtime_binding_hash=state.runtime_binding_hash,
        execution_binding=state.execution_binding,
        execution_binding_digest=state.execution_binding_digest,
        execution_input_hash=state.execution_input_hash,
        execution_proof=state.execution_proof,
        protected_compute_witness=state.protected_compute_witness,
        intent_binding=state.intent_binding,
        intent_adjudication=state.intent_adjudication,
        intent_adjudication_digest=state.intent_adjudication_digest,
    )


def _build_policy_runtime_state(
    classification_risk: RiskLevel,
    engine: PolicyEngine,
    *,
    action_intent: ActionIntent | None,
) -> _PolicyRuntimeState:
    trusted_intent_material = resolve_trusted_intent_material(engine, action_intent)
    return _initial_policy_runtime_state(
        classification_risk,
        confirmation_capable=engine.supports_trusted_confirmation(),
        intent_binding=(
            trusted_intent_material.intent_binding if trusted_intent_material is not None else None
        ),
        intent_adjudication=(
            trusted_intent_material.intent_adjudication
            if trusted_intent_material is not None
            else None
        ),
        intent_adjudication_digest=(
            trusted_intent_material.intent_adjudication_digest
            if trusted_intent_material is not None
            else None
        ),
    )


def evaluate_policy(
    prompt: str,
    settings: Settings,
    engine: PolicyEngine,
    *,
    action_intent: ActionIntent | None = None,
) -> PolicyEvaluation:
    """Evaluate routing and confirmation requirements for one prompt."""
    classification = engine.classify(prompt)
    state = _build_policy_runtime_state(
        classification.risk_level,
        engine,
        action_intent=action_intent,
    )

    def apply_secure_decision(decision: SecureInferenceDecision) -> None:
        authoritative_execution_binding = decision.execution_binding
        _record_secure_inference_decision(
            state,
            decision,
            authoritative_execution_binding=authoritative_execution_binding,
        )

    _apply_prompt_secure_inference(
        state,
        prompt,
        settings,
        engine,
        classification_risk=classification.risk_level,
        apply_secure_decision=apply_secure_decision,
    )
    route = engine.decide_route(
        state.risk_level,
        settings.endpoint_trust_level,
        force_redact=settings.force_redact_private_cloud,
    )
    confirmation_required = requires_trusted_confirmation(
        state.risk_level,
        settings.endpoint_trust_level,
        settings.require_trusted_confirmation,
    )
    if confirmation_required and state.confirmation_capable:
        _ensure_confirmation_binding_runtime(
            state,
            prompt,
            settings,
            engine,
            apply_secure_decision,
        )
    return _build_policy_evaluation(
        state,
        route=route,
        confirmation_required=confirmation_required,
    )


def requires_trusted_confirmation(
    risk_level: RiskLevel,
    trust_level: EndpointTrustLevel,
    enabled: bool,
) -> bool:
    """Return whether the current action must be confirmation-bound."""
    if not enabled or risk_level == RiskLevel.BLOCKED:
        return False
    return trust_level != EndpointTrustLevel.LOCAL or risk_level == RiskLevel.SENSITIVE
