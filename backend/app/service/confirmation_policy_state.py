"""State containers for policy evaluation."""

from __future__ import annotations

from dataclasses import dataclass

from backend.app.core.action_intent import IntentAdjudication, IntentBinding
from backend.app.core.execution_binding import ExecutionBinding, ProtectedComputeWitness
from backend.app.core.types import RiskLevel, RiskSource, RouteDecision
from backend.app.policy.engine import (
    AttestationReport,
    SecureInferenceDecision,
    SecureInferenceStatus,
)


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
class PolicyRuntimeState:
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


def initial_policy_runtime_state(
    classification_risk: RiskLevel,
    *,
    confirmation_capable: bool,
    intent_binding: IntentBinding | None,
    intent_adjudication: IntentAdjudication | None,
    intent_adjudication_digest: str | None,
) -> PolicyRuntimeState:
    risk_level = classification_risk
    intent_promoted = False
    if (
        risk_level == RiskLevel.NORMAL
        and intent_adjudication is not None
        and intent_adjudication.intent_risk == RiskLevel.SENSITIVE
    ):
        risk_level = RiskLevel.SENSITIVE
        intent_promoted = True
    return PolicyRuntimeState(
        risk_level=risk_level,
        confirmation_capable=confirmation_capable,
        intent_promoted=intent_promoted,
        intent_binding=intent_binding,
        intent_adjudication=intent_adjudication,
        intent_adjudication_digest=intent_adjudication_digest,
    )


def build_policy_evaluation(
    state: PolicyRuntimeState,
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
