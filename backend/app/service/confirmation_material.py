"""Stable confirmation material bound to runtime state."""

from __future__ import annotations

from backend.app.core.action_intent import (
    ActionIntent,
    IntentBinding,
    build_intent_adjudication_digest,
)
from backend.app.core.config import Settings
from backend.app.core.decision_binding import (
    DecisionBinding,
    build_decision_binding,
    build_decision_binding_digest,
)
from backend.app.core.execution_binding import ProtectedComputeWitness
from backend.app.policy.engine import (
    ConfirmationRuntimeEvidence,
    ConfirmationSession,
    PolicyEngine,
)
from backend.app.service.chat_models import ConfirmationContext
from backend.app.service.confirmation_material_contracts import (
    ConfirmationMaterial,
    confirmation_material_from_derived,
)
from backend.app.service.confirmation_material_contracts import (
    confirmation_material as _confirmation_material,
)
from backend.app.service.confirmation_material_contracts import (
    protected_compute_witness_for_material as _protected_compute_witness_for_material,
)
from backend.app.service.confirmation_material_contracts import (
    session_bound_confirmation_material as _session_bound_confirmation_material,
)
from backend.app.service.confirmation_material_contracts import (
    validated_confirmation_material as _validated_confirmation_material,
)
from backend.app.service.confirmation_material_helpers import (
    ConfirmationEvaluation,
    ConfirmationInputContractError,
    build_action_digest,
    build_action_summary,
    build_display_hash,
    build_validated_decision_binding,
    resolve_execution_binding_digest,
    resolve_intent_binding,
)


def _build_confirmation_material_for_decision_binding(
    prompt: str,
    decision_binding: DecisionBinding,
    evaluation: ConfirmationEvaluation,
    *,
    action_intent: ActionIntent | None,
) -> ConfirmationMaterial:
    action_summary = (
        evaluation.intent_binding.action_intent_summary
        if evaluation.intent_binding is not None
        else build_action_summary(
            prompt,
            decision_binding.model,
            decision_binding.target,
            action_intent=action_intent,
        )
    )
    intent_binding = resolve_intent_binding(
        evaluation,
        action_summary,
        action_intent=action_intent,
    )
    intent_adjudication = evaluation.intent_adjudication
    intent_adjudication_digest = evaluation.intent_adjudication_digest
    execution_binding = evaluation.execution_binding
    execution_binding_digest = resolve_execution_binding_digest(evaluation)
    if intent_adjudication_digest is None and intent_adjudication is not None:
        intent_adjudication_digest = build_intent_adjudication_digest(intent_adjudication)
    protected_compute_witness = ProtectedComputeWitness.from_execution_binding(execution_binding)
    decision_binding_digest = build_decision_binding_digest(decision_binding)
    display_hash = build_display_hash(action_summary)
    action_digest = build_action_digest(
        decision_binding,
        display_hash=display_hash,
        protected_compute_witness=protected_compute_witness,
        intent_binding=intent_binding,
        decision_binding_digest=decision_binding_digest,
        execution_binding_digest=execution_binding_digest,
        intent_adjudication_digest=intent_adjudication_digest,
    )
    return ConfirmationMaterial(
        target=decision_binding.target,
        action_summary=action_summary,
        display_hash=display_hash,
        action_digest=action_digest,
        decision_binding=decision_binding,
        decision_binding_digest=decision_binding_digest,
        intent_binding=intent_binding,
        execution_binding=execution_binding,
        execution_binding_digest=execution_binding_digest,
        execution_lineage_digest=None,
        intent_adjudication=intent_adjudication,
        intent_adjudication_digest=intent_adjudication_digest,
    )


def confirmation_material_from_session(
    session: ConfirmationSession,
    *,
    target: str,
) -> ConfirmationMaterial:
    """Build confirmation material from TA-issued session evidence."""

    if (
        session.action_digest is None
        or session.action_summary is None
        or session.display_hash is None
        or session.decision_binding is None
        or session.decision_binding_digest is None
        or session.intent_binding is None
    ):
        msg = "TA did not return canonical confirmation material"
        raise RuntimeError(msg)
    return _validated_confirmation_material(
        _confirmation_material(
            target=target,
            action_summary=session.action_summary,
            display_hash=session.display_hash,
            action_digest=session.action_digest,
            decision_binding=session.decision_binding,
            decision_binding_digest=session.decision_binding_digest,
            intent_binding=session.intent_binding,
            execution_binding=session.execution_binding,
            execution_binding_digest=session.execution_binding_digest,
            execution_lineage_digest=session.execution_lineage_digest,
            intent_adjudication=session.intent_adjudication,
            intent_adjudication_digest=session.intent_adjudication_digest,
        ),
        runtime_binding_hash=session.runtime_binding_hash,
        require_shared_buffer_lineage=True,
    )


def build_confirmation_material(
    prompt: str,
    model: str,
    settings: Settings,
    evaluation: ConfirmationEvaluation,
    *,
    target: str | None = None,
    action_intent: ActionIntent | None = None,
) -> ConfirmationMaterial:
    """Build approval material for the current request."""
    action_target = target or settings.confirmation_target
    decision_binding = build_decision_binding(
        prompt,
        model,
        action_target,
        evaluation.route,
        evaluation.risk_source,
        settings.endpoint_trust_level,
    )
    return _build_confirmation_material_for_decision_binding(
        prompt,
        decision_binding,
        evaluation,
        action_intent=action_intent,
    )


def build_confirmation_session_material(
    prompt: str,
    model: str,
    settings: Settings,
    evaluation: ConfirmationEvaluation,
    *,
    target: str | None = None,
    action_intent: ActionIntent | None = None,
) -> ConfirmationMaterial:
    """Build confirmation material that must fit Secure World session storage."""
    action_target = target or settings.confirmation_target
    decision_binding = build_validated_decision_binding(
        prompt,
        model,
        action_target,
        evaluation.route,
        evaluation.risk_source,
        settings.endpoint_trust_level,
    )
    return _build_confirmation_material_for_decision_binding(
        prompt,
        decision_binding,
        evaluation,
        action_intent=action_intent,
    )


def build_confirmation_context(
    session_id: str,
    capability: str,
    material: ConfirmationMaterial,
    *,
    runtime_evidence: ConfirmationRuntimeEvidence,
    approval_generation: int | None,
    protected_compute_witness: ProtectedComputeWitness | None = None,
    intent_binding: IntentBinding | None = None,
) -> ConfirmationContext:
    """Build the caller-visible confirmation context."""
    validated_material = _validated_confirmation_material(
        material,
        runtime_binding_hash=runtime_evidence.runtime_binding_hash,
        require_shared_buffer_lineage=True,
    )
    resolved_protected_compute_witness = _protected_compute_witness_for_material(
        validated_material,
        protected_compute_witness,
    )
    resolved_intent_binding = intent_binding or validated_material.intent_binding
    return ConfirmationContext(
        target=validated_material.target,
        action_digest=validated_material.action_digest,
        action_summary=validated_material.action_summary,
        display_hash=validated_material.display_hash,
        session_id=session_id,
        capability=capability,
        attestation_state=runtime_evidence.attestation_state,
        measurement=runtime_evidence.measurement,
        evidence_type=runtime_evidence.evidence_type,
        approval_generation=approval_generation,
        runtime_binding_hash=runtime_evidence.runtime_binding_hash,
        protected_compute_witness=resolved_protected_compute_witness,
        decision_binding=validated_material.decision_binding,
        decision_binding_digest=validated_material.decision_binding_digest,
        intent_binding=resolved_intent_binding,
        execution_binding=validated_material.execution_binding,
        execution_binding_digest=validated_material.execution_binding_digest,
        execution_lineage_digest=validated_material.execution_lineage_digest,
        intent_adjudication=validated_material.intent_adjudication,
        intent_adjudication_digest=validated_material.intent_adjudication_digest,
    )


def confirmation_material_from_context(
    context: ConfirmationContext,
) -> ConfirmationMaterial:
    """Rebuild canonical confirmation material from one internal confirmation context."""
    if (
        context.decision_binding is None
        or context.decision_binding_digest is None
        or context.intent_binding is None
    ):
        msg = "confirmation context is missing canonical confirmation material"
        raise RuntimeError(msg)
    if context.runtime_binding_hash is None:
        msg = "confirmation context is missing canonical runtime binding hash"
        raise RuntimeError(msg)
    return _validated_confirmation_material(
        ConfirmationMaterial(
            target=context.target,
            action_summary=context.action_summary,
            display_hash=context.display_hash,
            action_digest=context.action_digest,
            decision_binding=context.decision_binding,
            decision_binding_digest=context.decision_binding_digest,
            intent_binding=context.intent_binding,
            execution_binding=context.execution_binding,
            execution_binding_digest=context.execution_binding_digest,
            execution_lineage_digest=context.execution_lineage_digest,
            intent_adjudication=context.intent_adjudication,
            intent_adjudication_digest=context.intent_adjudication_digest,
        ),
        runtime_binding_hash=context.runtime_binding_hash,
        require_shared_buffer_lineage=True,
    )


def _confirmation_runtime_evidence_from_session(
    session: ConfirmationSession,
) -> ConfirmationRuntimeEvidence:
    if session.runtime_binding_hash is None:
        msg = "TA did not return canonical runtime binding hash"
        raise RuntimeError(msg)
    session_measurement = session.measurement
    attestation_measurement = session.attestation.measurement
    if (
        session_measurement is not None
        and attestation_measurement is not None
        and session_measurement != attestation_measurement
    ):
        msg = "Session measurement does not match bound attestation evidence"
        raise RuntimeError(msg)
    return ConfirmationRuntimeEvidence(
        attestation_state=session.attestation.state,
        runtime_binding_hash=session.runtime_binding_hash,
        measurement=session_measurement or attestation_measurement,
        evidence_type=session.attestation.evidence_type,
    )


def open_confirmation_context(
    engine: PolicyEngine,
    request_id: str,
    prompt: str,
    model: str,
    evaluation: ConfirmationEvaluation,
    settings: Settings,
    *,
    target: str | None = None,
    action_intent: ActionIntent | None = None,
) -> ConfirmationContext:
    """Open a Secure World session and return its confirmation context."""
    action_target = target or settings.confirmation_target
    execution_binding_digest = resolve_execution_binding_digest(evaluation)
    decision_binding = build_validated_decision_binding(
        prompt,
        model,
        action_target,
        evaluation.route,
        evaluation.risk_source,
        settings.endpoint_trust_level,
    )
    decision_binding_digest = build_decision_binding_digest(decision_binding)
    if action_intent is not None and engine.supports_trusted_confirmation_material():
        session = engine.open_confirmation_session(
            request_id,
            action_target,
            ("confirm", "invoke"),
            decision_binding=decision_binding,
            decision_binding_digest=decision_binding_digest,
            action_intent=action_intent,
            runtime_binding_hash=evaluation.runtime_binding_hash,
            execution_binding_digest=execution_binding_digest,
            execution_input_hash=evaluation.execution_input_hash,
            execution_proof=evaluation.execution_proof,
        )
        material = _session_bound_confirmation_material(
            confirmation_material_from_session(session, target=action_target),
            session,
        )
    else:
        material = build_confirmation_session_material(
            prompt,
            model,
            settings,
            evaluation,
            target=action_target,
            action_intent=action_intent,
        )
        session = engine.open_confirmation_session(
            request_id,
            material.target,
            ("confirm", "invoke"),
            action_digest=material.action_digest,
            action_summary=material.action_summary,
            display_hash=material.display_hash,
            decision_binding=material.decision_binding,
            decision_binding_digest=material.decision_binding_digest,
            runtime_binding_hash=evaluation.runtime_binding_hash,
            action_intent_digest=material.intent_binding.action_intent_digest,
            egress_intent_digest=material.intent_binding.egress_intent_digest,
            intent_adjudication=material.intent_adjudication,
            intent_adjudication_digest=material.intent_adjudication_digest,
            execution_binding_digest=execution_binding_digest,
            execution_input_hash=evaluation.execution_input_hash,
            execution_proof=evaluation.execution_proof,
        )
        material = _session_bound_confirmation_material(
            material,
            session,
        )
    runtime_evidence = _confirmation_runtime_evidence_from_session(session)
    return build_confirmation_context(
        session.session_id,
        session.capability,
        material,
        runtime_evidence=runtime_evidence,
        approval_generation=evaluation.approval_generation,
        intent_binding=material.intent_binding,
    )


__all__ = [
    "ConfirmationInputContractError",
    "ConfirmationMaterial",
    "build_action_digest",
    "build_action_summary",
    "build_confirmation_context",
    "build_confirmation_material",
    "build_confirmation_session_material",
    "build_display_hash",
    "build_validated_decision_binding",
    "confirmation_material_from_context",
    "confirmation_material_from_derived",
    "confirmation_material_from_session",
    "open_confirmation_context",
    "resolve_execution_binding_digest",
]
