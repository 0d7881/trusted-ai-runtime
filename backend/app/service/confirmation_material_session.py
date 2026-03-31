"""Session-bound confirmation material helpers."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace

from backend.app.core.action_intent import ActionIntent
from backend.app.core.config import Settings
from backend.app.core.decision_binding import (
    DecisionBinding,
    build_decision_binding_digest,
)
from backend.app.core.execution_binding import build_execution_binding_digest
from backend.app.policy.engine import (
    ConfirmationRuntimeEvidence,
    ConfirmationSession,
    PolicyEngine,
)
from backend.app.service.action_intent import observe_prompt_for_action
from backend.app.service.confirmation_material_contracts import (
    ConfirmationMaterial,
)
from backend.app.service.confirmation_material_contracts import (
    expected_action_digest as _expected_action_digest,
)
from backend.app.service.confirmation_material_contracts import (
    resolve_session_bound_execution_lineage_digest as _resolve_session_lineage_digest_impl,
)
from backend.app.service.confirmation_material_contracts import (
    validated_confirmation_material as _validated_confirmation_material,
)
from backend.app.service.confirmation_material_helpers import (
    ConfirmationEvaluation,
)


def confirmation_runtime_evidence_from_session(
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


def _resolve_session_bound_execution_lineage_digest(
    material: ConfirmationMaterial,
    session: ConfirmationSession,
) -> str | None:
    return _resolve_session_lineage_digest_impl(material, session)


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
    bound_material = replace(
        material,
        decision_binding=session.decision_binding,
        decision_binding_digest=session.decision_binding_digest,
        execution_binding=session.execution_binding,
        execution_binding_digest=session.execution_binding_digest,
        execution_lineage_digest=_resolve_session_bound_execution_lineage_digest(
            material,
            session,
        ),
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


def open_structured_confirmation_session(
    engine: PolicyEngine,
    request_id: str,
    action_target: str,
    prompt: str,
    evaluation: ConfirmationEvaluation,
    action_intent: ActionIntent,
    decision_binding: DecisionBinding,
    decision_binding_digest: str,
    execution_binding_digest: str | None,
    confirmation_material_from_session: Callable[..., ConfirmationMaterial],
) -> tuple[ConfirmationSession, ConfirmationMaterial]:
    prompt_observation = observe_prompt_for_action(prompt, action_intent)
    session = engine.open_confirmation_session(
        request_id,
        action_target,
        ("confirm", "invoke"),
        decision_binding=decision_binding,
        decision_binding_digest=decision_binding_digest,
        action_intent=action_intent,
        prompt_observation=prompt_observation,
        runtime_binding_hash=evaluation.runtime_binding_hash,
        execution_binding_digest=execution_binding_digest,
        execution_input_hash=evaluation.execution_input_hash,
        execution_proof=evaluation.execution_proof,
    )
    return session, session_bound_confirmation_material(
        confirmation_material_from_session(session, target=action_target),
        session,
    )


def open_legacy_confirmation_session(
    engine: PolicyEngine,
    request_id: str,
    prompt: str,
    model: str,
    settings: Settings,
    evaluation: ConfirmationEvaluation,
    target: str,
    action_intent: ActionIntent | None,
    execution_binding_digest: str | None,
    build_confirmation_session_material: Callable[..., ConfirmationMaterial],
) -> tuple[ConfirmationSession, ConfirmationMaterial]:
    material = build_confirmation_session_material(
        prompt,
        model,
        settings,
        evaluation,
        target=target,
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
    return session, session_bound_confirmation_material(material, session)
