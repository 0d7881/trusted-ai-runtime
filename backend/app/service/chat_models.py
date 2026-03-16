"""Shared result types for the chat pipeline."""

from __future__ import annotations

from dataclasses import dataclass

from backend.app.core.action_intent import IntentAdjudication, IntentBinding
from backend.app.core.decision_binding import DecisionBinding
from backend.app.core.execution_binding import ExecutionBinding, ProtectedComputeWitness
from backend.app.core.types import (
    AttestationState,
    OutputAction,
    RiskLevel,
    RiskSource,
    RouteDecision,
)


@dataclass(frozen=True)
class ConfirmationContext:
    """Trusted confirmation metadata returned to the caller."""

    target: str
    action_digest: str
    action_summary: str
    display_hash: str
    session_id: str
    capability: str
    attestation_state: AttestationState
    measurement: str | None = None
    evidence_type: str | None = None
    approval_generation: int | None = None
    runtime_binding_hash: str | None = None
    protected_compute_witness: ProtectedComputeWitness | None = None
    decision_binding: DecisionBinding | None = None
    decision_binding_digest: str | None = None
    intent_binding: IntentBinding | None = None
    execution_binding: ExecutionBinding | None = None
    execution_binding_digest: str | None = None
    execution_lineage_digest: str | None = None
    intent_adjudication: IntentAdjudication | None = None
    intent_adjudication_digest: str | None = None


@dataclass(frozen=True)
class PipelineResult:
    """Final result returned by the chat pipeline."""

    route: RouteDecision
    risk_level: RiskLevel
    response: str
    redaction_applied: bool = False
    redaction_count: int = 0
    redacted_types: tuple[str, ...] = ()
    output_filtered: bool = False
    output_risk: RiskLevel = RiskLevel.NORMAL
    output_action: OutputAction = OutputAction.ALLOW
    confirmation_required: bool = False
    confirmation_bound: bool = False
    confirmation_display_bound: bool = False
    approval_generation: int | None = None
    protected_compute_witness: ProtectedComputeWitness | None = None
    decision_binding: DecisionBinding | None = None
    decision_binding_digest: str | None = None
    intent_binding: IntentBinding | None = None
    execution_binding: ExecutionBinding | None = None
    execution_binding_digest: str | None = None
    confirmation_context: ConfirmationContext | None = None
    intent_adjudication: IntentAdjudication | None = None
    intent_adjudication_digest: str | None = None
    secure_inference_applied: bool = False
    secure_inference_label: RiskLevel | None = None
    secure_inference_score: float | None = None
    risk_source: RiskSource = RiskSource.RULES
