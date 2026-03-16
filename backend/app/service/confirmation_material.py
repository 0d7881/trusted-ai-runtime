"""Stable confirmation material bound to runtime state."""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

from backend.app.core.action_intent import (
    ActionIntent,
    IntentAdjudication,
    IntentBinding,
    build_intent_adjudication_digest,
)
from backend.app.core.config import Settings
from backend.app.core.decision_binding import (
    DecisionBinding,
    build_decision_binding,
    build_decision_binding_digest,
)
from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    ProtectedComputeWitness,
    build_execution_binding_digest,
)
from backend.app.policy.engine import (
    ConfirmationRuntimeEvidence,
    ConfirmationSession,
    PolicyEngine,
)
from backend.app.service.chat_models import ConfirmationContext
from backend.app.service.confirmation_material_helpers import (
    ConfirmationEvaluation,
    ConfirmationInputContractError,
    build_action_digest,
    build_action_summary,
    build_display_hash,
    build_validated_decision_binding,
    resolve_execution_binding_digest,
    resolve_intent_binding,
    shared_buffer_lineage_required,
)


@dataclass(frozen=True)
class ConfirmationMaterial:
    """Approval material shared across confirmation flows."""

    target: str
    action_summary: str
    display_hash: str
    action_digest: str
    decision_binding: DecisionBinding
    decision_binding_digest: str
    intent_binding: IntentBinding
    execution_binding: ExecutionBinding | None = None
    execution_binding_digest: str | None = None
    execution_lineage_digest: str | None = None
    intent_adjudication: IntentAdjudication | None = None
    intent_adjudication_digest: str | None = None


_HEX_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


def confirmation_material_from_derived(
    target: str,
    action_digest: str,
    action_summary: str,
    display_hash: str,
    decision_binding: DecisionBinding,
    decision_binding_digest: str,
    intent_binding: IntentBinding,
    *,
    runtime_binding_hash: str,
    execution_binding: ExecutionBinding | None = None,
    execution_binding_digest: str | None = None,
    execution_lineage_digest: str | None = None,
    intent_adjudication: IntentAdjudication | None = None,
    intent_adjudication_digest: str | None = None,
) -> ConfirmationMaterial:
    """Build confirmation material from TA-derived canonical evidence."""

    return _validated_confirmation_material(
        ConfirmationMaterial(
            target=target,
            action_summary=action_summary,
            display_hash=display_hash,
            action_digest=action_digest,
            decision_binding=decision_binding,
            decision_binding_digest=decision_binding_digest,
            intent_binding=intent_binding,
            execution_binding=execution_binding,
            execution_binding_digest=execution_binding_digest,
            execution_lineage_digest=execution_lineage_digest,
            intent_adjudication=intent_adjudication,
            intent_adjudication_digest=intent_adjudication_digest,
        ),
        runtime_binding_hash=runtime_binding_hash,
        require_shared_buffer_lineage=True,
    )


def _validated_confirmation_material(
    material: ConfirmationMaterial,
    *,
    runtime_binding_hash: str | None,
    require_shared_buffer_lineage: bool = False,
) -> ConfirmationMaterial:
    if material.intent_binding.action_intent_summary != material.action_summary:
        msg = "TA returned inconsistent intent binding summary"
        raise RuntimeError(msg)
    if build_display_hash(material.action_summary) != material.display_hash:
        msg = "TA returned inconsistent display hash"
        raise RuntimeError(msg)
    if build_decision_binding_digest(material.decision_binding) != material.decision_binding_digest:
        msg = "TA returned inconsistent decision binding digest"
        raise RuntimeError(msg)
    if material.intent_adjudication is None:
        if material.intent_adjudication_digest is not None:
            msg = "TA returned intent adjudication digest without adjudication object"
            raise RuntimeError(msg)
    else:
        if material.intent_adjudication_digest is None:
            msg = "TA returned incomplete intent adjudication evidence"
            raise RuntimeError(msg)
        if (
            build_intent_adjudication_digest(material.intent_adjudication)
            != material.intent_adjudication_digest
        ):
            msg = "TA returned inconsistent intent adjudication digest"
            raise RuntimeError(msg)
    if material.execution_binding is None:
        if material.execution_binding_digest is not None:
            msg = "TA returned execution binding digest without execution binding"
            raise RuntimeError(msg)
    else:
        if material.execution_binding_digest is None:
            msg = "TA returned incomplete execution binding evidence"
            raise RuntimeError(msg)
        if (
            build_execution_binding_digest(material.execution_binding)
            != material.execution_binding_digest
        ):
            msg = "TA returned inconsistent execution binding digest"
            raise RuntimeError(msg)
    if material.execution_lineage_digest is not None:
        if material.execution_binding is None:
            msg = "TA returned execution lineage digest without execution binding"
            raise RuntimeError(msg)
        if material.intent_adjudication is None:
            msg = "TA returned execution lineage digest without structured intent evidence"
            raise RuntimeError(msg)
        if material.execution_binding.input_origin != ExecutionInputOrigin.SHARED_BUFFER:
            msg = "TA returned execution lineage digest for a non-shared-buffer action"
            raise RuntimeError(msg)
        if not _HEX_DIGEST_RE.fullmatch(material.execution_lineage_digest):
            msg = "TA returned malformed execution lineage digest"
            raise RuntimeError(msg)
    if (
        require_shared_buffer_lineage
        and _requires_shared_buffer_lineage(material)
        and material.execution_lineage_digest is None
    ):
        msg = "TA returned incomplete shared-buffer execution lineage evidence"
        raise RuntimeError(msg)
    if runtime_binding_hash is None:
        msg = "TA did not return canonical runtime binding hash"
        raise RuntimeError(msg)
    if _expected_action_digest(material, runtime_binding_hash) != material.action_digest:
        msg = "TA returned inconsistent action digest"
        raise RuntimeError(msg)
    return material


def _protected_compute_witness_for_material(
    material: ConfirmationMaterial,
    protected_compute_witness: ProtectedComputeWitness | None,
) -> ProtectedComputeWitness | None:
    material_witness = ProtectedComputeWitness.from_execution_binding(material.execution_binding)
    if material_witness is not None:
        return material_witness
    return protected_compute_witness


def _expected_action_digest(
    material: ConfirmationMaterial,
    runtime_binding_hash: str,
) -> str:
    return build_action_digest(
        material.decision_binding,
        display_hash=material.display_hash,
        runtime_binding_hash=runtime_binding_hash,
        protected_compute_witness=ProtectedComputeWitness.from_execution_binding(
            material.execution_binding
        ),
        intent_binding=material.intent_binding,
        decision_binding_digest=material.decision_binding_digest,
        execution_binding_digest=material.execution_binding_digest,
        execution_lineage_digest=material.execution_lineage_digest,
        intent_adjudication_digest=material.intent_adjudication_digest,
    )


def _confirmation_material(
    target: str,
    action_summary: str,
    display_hash: str,
    action_digest: str,
    decision_binding: DecisionBinding,
    decision_binding_digest: str,
    intent_binding: IntentBinding,
    execution_binding: ExecutionBinding | None = None,
    execution_binding_digest: str | None = None,
    execution_lineage_digest: str | None = None,
    intent_adjudication: IntentAdjudication | None = None,
    intent_adjudication_digest: str | None = None,
) -> ConfirmationMaterial:
    return ConfirmationMaterial(
        target=target,
        action_summary=action_summary,
        display_hash=display_hash,
        action_digest=action_digest,
        decision_binding=decision_binding,
        decision_binding_digest=decision_binding_digest,
        intent_binding=intent_binding,
        execution_binding=execution_binding,
        execution_binding_digest=execution_binding_digest,
        execution_lineage_digest=execution_lineage_digest,
        intent_adjudication=intent_adjudication,
        intent_adjudication_digest=intent_adjudication_digest,
    )


def _shared_buffer_lineage_required(
    execution_binding: ExecutionBinding | None,
    intent_adjudication: IntentAdjudication | None,
) -> bool:
    return shared_buffer_lineage_required(
        execution_binding,
        intent_adjudication,
    )


def _requires_shared_buffer_lineage(material: ConfirmationMaterial) -> bool:
    return _shared_buffer_lineage_required(
        material.execution_binding,
        material.intent_adjudication,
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


def _session_bound_confirmation_material(
    material: ConfirmationMaterial,
    session: ConfirmationSession,
) -> ConfirmationMaterial:
    session_runtime_binding_hash = session.runtime_binding_hash
    if session_runtime_binding_hash is None:
        msg = "TA did not return session-bound runtime binding hash"
        raise RuntimeError(msg)
    if build_decision_binding_digest(material.decision_binding) != material.decision_binding_digest:
        msg = "local confirmation material has inconsistent decision binding digest"
        raise RuntimeError(msg)
    if session.decision_binding is None or session.decision_binding_digest is None:
        msg = "TA did not return session-bound decision binding evidence"
        raise RuntimeError(msg)
    if build_decision_binding_digest(session.decision_binding) != session.decision_binding_digest:
        msg = "TA returned inconsistent session-bound decision binding digest"
        raise RuntimeError(msg)
    if material.decision_binding_digest != session.decision_binding_digest:
        msg = "TA returned session-bound decision binding for a different action"
        raise RuntimeError(msg)
    if material.execution_binding is None:
        if session.execution_binding is not None or session.execution_binding_digest is not None:
            msg = "TA returned session-bound execution binding without local execution binding"
            raise RuntimeError(msg)
        if session.execution_lineage_digest is not None:
            msg = "TA returned session-bound execution lineage without local execution binding"
            raise RuntimeError(msg)
        bound_material = replace(
            material,
            decision_binding=session.decision_binding,
            decision_binding_digest=session.decision_binding_digest,
        )
        return _validated_confirmation_material(
            replace(
                bound_material,
                action_digest=_expected_action_digest(
                    bound_material,
                    session_runtime_binding_hash,
                ),
            ),
            runtime_binding_hash=session_runtime_binding_hash,
            require_shared_buffer_lineage=True,
        )
    if session.execution_binding is None or session.execution_binding_digest is None:
        msg = "TA did not return session-bound execution binding evidence"
        raise RuntimeError(msg)
    if (
        build_execution_binding_digest(session.execution_binding)
        != session.execution_binding_digest
    ):
        msg = "TA returned inconsistent session-bound execution binding digest"
        raise RuntimeError(msg)
    resolved_execution_lineage_digest = _resolve_session_bound_execution_lineage_digest(
        material,
        session,
    )
    bound_material = replace(
        material,
        decision_binding=session.decision_binding,
        decision_binding_digest=session.decision_binding_digest,
        execution_binding=session.execution_binding,
        execution_binding_digest=session.execution_binding_digest,
        execution_lineage_digest=resolved_execution_lineage_digest,
    )
    return _validated_confirmation_material(
        replace(
            bound_material,
            action_digest=_expected_action_digest(
                bound_material,
                session_runtime_binding_hash,
            ),
        ),
        runtime_binding_hash=session_runtime_binding_hash,
        require_shared_buffer_lineage=True,
    )


def _resolve_session_bound_execution_lineage_digest(
    material: ConfirmationMaterial,
    session: ConfirmationSession,
) -> str | None:
    session_execution_lineage_digest = session.execution_lineage_digest
    if session_execution_lineage_digest is None and _shared_buffer_lineage_required(
        session.execution_binding,
        material.intent_adjudication or session.intent_adjudication,
    ):
        msg = "TA did not return session-bound execution lineage evidence"
        raise RuntimeError(msg)
    if session_execution_lineage_digest is None:
        return material.execution_lineage_digest
    if session.execution_binding is None or session.execution_binding_digest is None:
        msg = "TA returned session-bound execution lineage without session-bound execution binding"
        raise RuntimeError(msg)
    if (
        material.execution_lineage_digest is not None
        and material.execution_lineage_digest != session_execution_lineage_digest
    ):
        msg = "TA returned session-bound execution lineage for a different action"
        raise RuntimeError(msg)
    return session_execution_lineage_digest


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
