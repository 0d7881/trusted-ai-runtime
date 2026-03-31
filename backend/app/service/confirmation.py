"""Trusted confirmation service entrypoints."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from backend.app.core.action_intent import ActionIntent, IntentAdjudication, IntentBinding
from backend.app.core.config import Settings
from backend.app.core.decision_binding import (
    DecisionBinding,
    build_decision_binding,
    build_decision_binding_digest,
)
from backend.app.core.execution_binding import (
    ExecutionBinding,
    ProtectedComputeWitness,
    build_execution_binding_digest,
)
from backend.app.core.types import AttestationState, RiskLevel, RouteDecision
from backend.app.policy.engine import (
    AttestationReport,
    ConfirmationRuntimeEvidence,
    get_engine,
)
from backend.app.service.action_intent import build_intent_binding
from backend.app.service.confirmation_material import (
    ConfirmationMaterial,
    build_action_digest,
    build_action_summary,
    build_confirmation_context,
    build_confirmation_material,
    build_display_hash,
    confirmation_material_from_derived,
    open_confirmation_context,
)
from backend.app.service.confirmation_policy import (
    SecureInferenceUnavailableError,
    evaluate_policy,
    requires_trusted_confirmation,
)
from backend.app.service.confirmation_policy_state import PolicyEvaluation
from backend.app.service.confirmation_surface import (
    approve_result_payload_from_surface,
    challenge_result_payload_from_surface,
    confirmation_surface_from_context,
)


@dataclass(frozen=True, slots=True)
class ConfirmationChallengeResult:
    """Service-layer challenge result before API serialization."""

    required: bool
    available: bool
    input_risk: RiskLevel
    path: RouteDecision
    reason: str | None = None
    action_digest: str | None = None
    action_summary: str | None = None
    display_hash: str | None = None
    approval_generation: int | None = None
    runtime_binding_hash: str | None = None
    protected_compute_witness: ProtectedComputeWitness | None = None
    decision_binding: DecisionBinding | None = None
    decision_binding_digest: str | None = None
    intent_binding: IntentBinding | None = None
    execution_binding: ExecutionBinding | None = None
    execution_binding_digest: str | None = None
    intent_adjudication: IntentAdjudication | None = None
    intent_adjudication_digest: str | None = None
    session_id: str | None = None
    capability: str | None = None
    target: str | None = None
    attestation_state: AttestationState = AttestationState.NOT_APPLICABLE
    measurement: str | None = None
    evidence_type: str | None = None


@dataclass(frozen=True, slots=True)
class ConfirmationApproveResult:
    """Service-layer approval result before API serialization."""

    session_id: str
    action_digest: str
    display_hash: str
    confirmation_token: str
    attestation_state: AttestationState
    measurement: str | None = None
    approval_generation: int | None = None
    runtime_binding_hash: str | None = None
    protected_compute_witness: ProtectedComputeWitness | None = None
    decision_binding: DecisionBinding | None = None
    decision_binding_digest: str | None = None
    intent_binding: IntentBinding | None = None
    execution_binding: ExecutionBinding | None = None
    execution_binding_digest: str | None = None


def _execution_binding_digest(
    execution_binding: ExecutionBinding | None,
    execution_binding_digest: str | None,
) -> str | None:
    if execution_binding_digest is not None:
        return execution_binding_digest
    if execution_binding is None:
        return None
    return build_execution_binding_digest(execution_binding)


def _validated_decision_binding(
    decision_binding: DecisionBinding | None,
    decision_binding_digest: str | None,
) -> tuple[DecisionBinding, str]:
    if decision_binding is None or decision_binding_digest is None:
        msg = "TA did not return canonical decision binding evidence"
        raise RuntimeError(msg)
    if build_decision_binding_digest(decision_binding) != decision_binding_digest:
        msg = "TA returned inconsistent decision binding digest"
        raise RuntimeError(msg)
    return decision_binding, decision_binding_digest


def _validated_execution_binding(
    execution_binding: ExecutionBinding | None,
    execution_binding_digest: str | None,
) -> tuple[ExecutionBinding, str]:
    if execution_binding is None or execution_binding_digest is None:
        msg = "TA did not return canonical execution binding evidence"
        raise RuntimeError(msg)
    if build_execution_binding_digest(execution_binding) != execution_binding_digest:
        msg = "TA returned inconsistent execution binding digest"
        raise RuntimeError(msg)
    return execution_binding, execution_binding_digest


def _resolve_approval_intent_binding(
    action_summary: str,
    intent_binding: IntentBinding | None,
) -> IntentBinding:
    if intent_binding is not None and intent_binding.action_intent_summary != action_summary:
        msg = "intent_binding.action_intent_summary does not match action_summary"
        raise RuntimeError(msg)
    return intent_binding or build_intent_binding(
        action_summary,
        action_intent=None,
    )


def _validate_runtime_evidence(
    runtime_evidence: ConfirmationRuntimeEvidence,
    runtime_binding_hash: str,
) -> None:
    if runtime_evidence.runtime_binding_hash != runtime_binding_hash:
        msg = "Confirmation runtime evidence does not match approved runtime binding hash"
        raise RuntimeError(msg)


def _challenge_without_session(
    evaluation: PolicyEvaluation,
    *,
    available: bool,
    reason: str,
    report: AttestationReport,
) -> ConfirmationChallengeResult:
    return ConfirmationChallengeResult(
        required=False,
        available=available,
        reason=reason,
        input_risk=evaluation.risk_level,
        path=evaluation.route,
        protected_compute_witness=evaluation.protected_compute_witness,
        decision_binding=None,
        decision_binding_digest=None,
        intent_binding=None,
        execution_binding=evaluation.execution_binding,
        execution_binding_digest=_execution_binding_digest(
            evaluation.execution_binding,
            evaluation.execution_binding_digest,
        ),
        intent_adjudication=evaluation.intent_adjudication,
        intent_adjudication_digest=evaluation.intent_adjudication_digest,
        attestation_state=report.state,
        measurement=report.measurement,
        evidence_type=report.evidence_type,
    )


def _challenge_without_confirmation_support(
    evaluation: PolicyEvaluation,
    report: AttestationReport,
) -> ConfirmationChallengeResult:
    return ConfirmationChallengeResult(
        required=True,
        available=False,
        reason="engine_unavailable",
        input_risk=evaluation.risk_level,
        path=evaluation.route,
        protected_compute_witness=evaluation.protected_compute_witness,
        decision_binding=None,
        decision_binding_digest=None,
        intent_binding=None,
        execution_binding=evaluation.execution_binding,
        execution_binding_digest=_execution_binding_digest(
            evaluation.execution_binding,
            evaluation.execution_binding_digest,
        ),
        intent_adjudication=evaluation.intent_adjudication,
        intent_adjudication_digest=evaluation.intent_adjudication_digest,
        attestation_state=report.state,
        measurement=report.measurement,
        evidence_type=report.evidence_type,
    )


def create_confirmation_challenge(
    prompt: str,
    model: str,
    settings: Settings,
    *,
    action_intent: ActionIntent | None = None,
    target: str | None = None,
) -> ConfirmationChallengeResult:
    """Create a confirmation challenge for a protected action."""
    engine = get_engine(settings)
    evaluation = evaluate_policy(prompt, settings, engine, action_intent=action_intent)
    report = engine.get_attestation_report()

    if evaluation.route == RouteDecision.REJECT:
        return _challenge_without_session(
            evaluation,
            available=engine.supports_trusted_confirmation(),
            reason="blocked_input",
            report=report,
        )

    if not evaluation.confirmation_required:
        return _challenge_without_session(
            evaluation,
            available=engine.supports_trusted_confirmation(),
            reason="not_required",
            report=report,
        )

    if not engine.supports_trusted_confirmation():
        return _challenge_without_confirmation_support(evaluation, report)

    context = open_confirmation_context(
        engine,
        str(uuid.uuid4()),
        prompt,
        model,
        evaluation,
        settings,
        target=target,
        action_intent=action_intent,
    )
    surface = confirmation_surface_from_context(context)
    return ConfirmationChallengeResult(
        **challenge_result_payload_from_surface(
            surface,
            input_risk=evaluation.risk_level,
            path=evaluation.route,
        )
    )


def approve_confirmation(
    session_id: str,
    capability: str,
    action_digest: str,
    action_summary: str,
    display_hash: str,
    approval_generation: int | None,
    runtime_binding_hash: str,
    settings: Settings,
    intent_binding: IntentBinding | None = None,
) -> ConfirmationApproveResult:
    """Issue a trusted confirmation token from Secure World."""
    if build_display_hash(action_summary) != display_hash:
        msg = "display_hash does not match action_summary"
        raise RuntimeError(msg)
    resolved_intent_binding = _resolve_approval_intent_binding(action_summary, intent_binding)
    engine = get_engine(settings)
    issued_confirmation = engine.issue_confirmation_token(
        session_id,
        capability,
        action_digest,
        action_summary,
        display_hash,
        runtime_binding_hash,
        action_intent_digest=resolved_intent_binding.action_intent_digest,
        egress_intent_digest=resolved_intent_binding.egress_intent_digest,
    )
    decision_binding, decision_binding_digest = _validated_decision_binding(
        issued_confirmation.decision_binding,
        issued_confirmation.decision_binding_digest,
    )
    execution_binding, execution_binding_digest = _validated_execution_binding(
        issued_confirmation.execution_binding,
        issued_confirmation.execution_binding_digest,
    )
    protected_compute_witness = ProtectedComputeWitness.from_execution_binding(execution_binding)
    runtime_evidence = engine.get_confirmation_runtime_evidence(runtime_binding_hash)
    _validate_runtime_evidence(runtime_evidence, runtime_binding_hash)
    resolved_generation = approval_generation
    if resolved_generation is None:
        resolved_generation = execution_binding.runtime_generation
    material = confirmation_material_from_derived(
        decision_binding.target,
        action_digest=action_digest,
        action_summary=action_summary,
        display_hash=display_hash,
        decision_binding=decision_binding,
        decision_binding_digest=decision_binding_digest,
        intent_binding=resolved_intent_binding,
        runtime_binding_hash=runtime_binding_hash,
        execution_binding=execution_binding,
        execution_binding_digest=execution_binding_digest,
        execution_lineage_digest=issued_confirmation.execution_lineage_digest,
        intent_adjudication=issued_confirmation.intent_adjudication,
        intent_adjudication_digest=issued_confirmation.intent_adjudication_digest,
    )
    context = build_confirmation_context(
        session_id,
        capability,
        material,
        runtime_evidence=runtime_evidence,
        approval_generation=resolved_generation,
        protected_compute_witness=protected_compute_witness,
        intent_binding=resolved_intent_binding,
    )
    surface = confirmation_surface_from_context(context)
    return ConfirmationApproveResult(
        **approve_result_payload_from_surface(
            surface,
            confirmation_token=issued_confirmation.token,
        )
    )


__all__ = [
    "ConfirmationApproveResult",
    "ConfirmationChallengeResult",
    "ConfirmationMaterial",
    "PolicyEvaluation",
    "SecureInferenceUnavailableError",
    "approve_confirmation",
    "build_action_digest",
    "build_action_summary",
    "build_confirmation_context",
    "build_confirmation_material",
    "build_decision_binding",
    "build_decision_binding_digest",
    "build_display_hash",
    "build_execution_binding_digest",
    "build_intent_binding",
    "create_confirmation_challenge",
    "evaluate_policy",
    "open_confirmation_context",
    "requires_trusted_confirmation",
]
