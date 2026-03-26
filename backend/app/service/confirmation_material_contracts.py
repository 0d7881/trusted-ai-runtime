"""Validation helpers for stable confirmation material."""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

from backend.app.core.action_intent import (
    IntentAdjudication,
    IntentBinding,
    build_intent_adjudication_digest,
)
from backend.app.core.decision_binding import DecisionBinding, build_decision_binding_digest
from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    ProtectedComputeWitness,
    build_execution_binding_digest,
)
from backend.app.policy.engine import ConfirmationSession
from backend.app.service.confirmation_material_helpers import (
    build_action_digest,
    build_display_hash,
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


def confirmation_material(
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


def shared_buffer_lineage_required_for_material(
    material: ConfirmationMaterial,
) -> bool:
    return shared_buffer_lineage_required(
        material.execution_binding,
        material.intent_adjudication,
    )


def expected_action_digest(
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


def validated_confirmation_material(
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
        and shared_buffer_lineage_required_for_material(material)
        and material.execution_lineage_digest is None
    ):
        msg = "TA returned incomplete shared-buffer execution lineage evidence"
        raise RuntimeError(msg)
    if runtime_binding_hash is None:
        msg = "TA did not return canonical runtime binding hash"
        raise RuntimeError(msg)
    if expected_action_digest(material, runtime_binding_hash) != material.action_digest:
        msg = "TA returned inconsistent action digest"
        raise RuntimeError(msg)
    return material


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
    return validated_confirmation_material(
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


def protected_compute_witness_for_material(
    material: ConfirmationMaterial,
    protected_compute_witness: ProtectedComputeWitness | None,
) -> ProtectedComputeWitness | None:
    material_witness = ProtectedComputeWitness.from_execution_binding(material.execution_binding)
    if material_witness is not None:
        return material_witness
    return protected_compute_witness


def resolve_session_bound_execution_lineage_digest(
    material: ConfirmationMaterial,
    session: ConfirmationSession,
) -> str | None:
    session_execution_lineage_digest = session.execution_lineage_digest
    if session_execution_lineage_digest is None and shared_buffer_lineage_required(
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


def session_bound_confirmation_material(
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
        return validated_confirmation_material(
            replace(
                bound_material,
                action_digest=expected_action_digest(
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
    resolved_execution_lineage_digest = resolve_session_bound_execution_lineage_digest(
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
    return validated_confirmation_material(
        replace(
            bound_material,
            action_digest=expected_action_digest(
                bound_material,
                session_runtime_binding_hash,
            ),
        ),
        runtime_binding_hash=session_runtime_binding_hash,
        require_shared_buffer_lineage=True,
    )


__all__ = [
    "ConfirmationMaterial",
    "confirmation_material",
    "confirmation_material_from_derived",
    "expected_action_digest",
    "protected_compute_witness_for_material",
    "session_bound_confirmation_material",
    "validated_confirmation_material",
]
