"""Shared contracts for policy engines and runtime evidence."""

from __future__ import annotations

from dataclasses import dataclass, replace

from backend.app.core.action_intent import IntentAdjudication, IntentBinding
from backend.app.core.decision_binding import DecisionBinding
from backend.app.core.execution_binding import ExecutionBinding, ExecutionInputOrigin
from backend.app.core.types import AttestationState, RiskLevel


@dataclass(frozen=True)
class AttestedRuntimeSnapshot:
    """Signed runtime snapshot carried by attestation evidence."""

    generation: int | None = None
    binding_hash: str | None = None
    storage_state: str | None = None
    storage_reason: str | None = None
    persisted_generation: int | None = None
    witness_generation: int | None = None


@dataclass(frozen=True)
class AttestationReport:
    """Attestation evidence for the Secure World runtime."""

    state: AttestationState
    measurement: str | None = None
    evidence_type: str | None = None
    message: str | None = None
    attested_runtime: AttestedRuntimeSnapshot | None = None


@dataclass(frozen=True)
class ConfirmationRuntimeEvidence:
    """Runtime evidence bound to one verified confirmation runtime hash."""

    attestation_state: AttestationState
    runtime_binding_hash: str
    measurement: str | None = None
    evidence_type: str | None = None


@dataclass(frozen=True)
class ConfirmationSession:
    """Trusted confirmation session metadata."""

    session_id: str
    capability: str
    target: str
    rights: tuple[str, ...]
    measurement: str | None
    attestation: AttestationReport
    expires_at: int | None = None
    runtime_binding_hash: str | None = None
    action_digest: str | None = None
    action_summary: str | None = None
    display_hash: str | None = None
    decision_binding: DecisionBinding | None = None
    decision_binding_digest: str | None = None
    intent_binding: IntentBinding | None = None
    intent_adjudication: IntentAdjudication | None = None
    intent_adjudication_digest: str | None = None
    execution_binding: ExecutionBinding | None = None
    execution_binding_digest: str | None = None
    execution_lineage_digest: str | None = None


@dataclass(frozen=True)
class IssuedConfirmation:
    """Trusted confirmation token with canonical bound evidence."""

    token: str
    decision_binding: DecisionBinding | None = None
    decision_binding_digest: str | None = None
    intent_adjudication: IntentAdjudication | None = None
    intent_adjudication_digest: str | None = None
    execution_binding: ExecutionBinding | None = None
    execution_binding_digest: str | None = None
    execution_lineage_digest: str | None = None


@dataclass(frozen=True)
class DerivedConfirmationMaterial:
    """Canonical approval material derived in the trusted side."""

    action_digest: str
    action_summary: str
    display_hash: str
    decision_binding: DecisionBinding
    decision_binding_digest: str
    intent_binding: IntentBinding
    intent_adjudication: IntentAdjudication | None = None
    intent_adjudication_digest: str | None = None
    execution_binding: ExecutionBinding | None = None
    execution_binding_digest: str | None = None
    execution_lineage_digest: str | None = None


@dataclass(frozen=True)
class SecureInferenceStatus:
    """Secure inference readiness for the active engine."""

    ready: bool
    feature_dim: int | None = None
    hidden_dim: int | None = None
    output_dim: int | None = None
    measurement: str | None = None
    encoder_measurement: str | None = None
    head_measurement: str | None = None
    generation: int | None = None
    binding_hash: str | None = None
    execution_binding_hash: str | None = None
    encoder_load_epoch: int | None = None
    head_load_epoch: int | None = None
    storage_state: str | None = None
    storage_reason: str | None = None
    persisted_generation: int | None = None
    witness_generation: int | None = None
    message: str | None = None
    prompt_probe_blocker: str | None = None
    attested: AttestedRuntimeSnapshot | None = None
    attested_consistent: bool | None = None
    attested_consistency_reason: str | None = None


def attested_runtime_consistency_reason(
    snapshot: AttestedRuntimeSnapshot | None,
    status: SecureInferenceStatus,
) -> str | None:
    if snapshot is None:
        return "Attestation did not include a signed runtime snapshot"
    checks = (
        ("generation", snapshot.generation, status.generation),
        ("binding_hash", snapshot.binding_hash, status.binding_hash),
        ("storage_state", snapshot.storage_state, status.storage_state),
        ("storage_reason", snapshot.storage_reason, status.storage_reason),
        ("persisted_generation", snapshot.persisted_generation, status.persisted_generation),
        ("witness_generation", snapshot.witness_generation, status.witness_generation),
    )
    for field_name, attested_value, live_value in checks:
        if attested_value != live_value:
            return (
                "Attested runtime snapshot does not match live secure runtime status "
                f"({field_name})"
            )
    return None


def merge_attested_runtime_snapshot(
    status: SecureInferenceStatus,
    snapshot: AttestedRuntimeSnapshot | None,
) -> SecureInferenceStatus:
    reason = attested_runtime_consistency_reason(snapshot, status)
    consistent = None if snapshot is None else reason is None
    return replace(
        status,
        attested=snapshot,
        attested_consistent=consistent,
        attested_consistency_reason=reason,
    )


@dataclass(frozen=True)
class SecureInferenceDecision:
    """Risk decision produced by the protected head."""

    risk_level: RiskLevel
    sensitive_score: float
    measurement: str | None = None
    encoder_measurement: str | None = None
    head_measurement: str | None = None
    generation: int | None = None
    buffer_zeroized: bool = False
    buffer_epoch: int | None = None
    execution_input_origin: ExecutionInputOrigin | None = None
    execution_binding: ExecutionBinding | None = None
    execution_binding_digest: str | None = None
    execution_input_hash: str | None = None
    execution_proof: str | None = None


@dataclass(frozen=True)
class ConfirmationBinding:
    """Session-bound confirmation material remembered by Secure World."""

    action_digest: str | None = None
    action_summary: str | None = None
    display_hash: str | None = None
    runtime_binding_hash: str | None = None
    action_intent_digest: str | None = None
    egress_intent_digest: str | None = None


@dataclass(frozen=True)
class MeasurementEvent:
    """A single event in the PCR-extend measurement chain."""

    index: int
    event_type: int
    event_name: str
    digest: str
    label: str
    runtime_generation: int
    component_load_epoch: int | None = None
    buffer_epoch: int | None = None
    execution_input_origin: ExecutionInputOrigin = ExecutionInputOrigin.NONE


@dataclass(frozen=True)
class MeasurementChain:
    """Full PCR measurement chain with ordered event log."""

    pcr: str
    events: tuple[MeasurementEvent, ...]


@dataclass(frozen=True)
class ComponentStatus:
    """Lifecycle status of a protected compute component."""

    id: int
    name: str
    state: str
    measurement: str | None
    load_epoch: int


__all__ = [
    "AttestationReport",
    "AttestedRuntimeSnapshot",
    "ComponentStatus",
    "ConfirmationBinding",
    "ConfirmationRuntimeEvidence",
    "ConfirmationSession",
    "DerivedConfirmationMaterial",
    "IssuedConfirmation",
    "MeasurementChain",
    "MeasurementEvent",
    "SecureInferenceDecision",
    "SecureInferenceStatus",
    "attested_runtime_consistency_reason",
    "merge_attested_runtime_snapshot",
]
