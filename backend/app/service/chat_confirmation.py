"""Trusted confirmation helpers for the chat pipeline."""

from __future__ import annotations

from dataclasses import dataclass

from backend.app.core.action_intent import ActionIntent
from backend.app.core.config import Settings
from backend.app.policy.engine import PolicyEngine
from backend.app.service.action_intent import observe_prompt_for_action
from backend.app.service.chat_models import ConfirmationContext
from backend.app.service.confirmation import (
    PolicyEvaluation,
    build_confirmation_context,
    build_decision_binding_digest,
    open_confirmation_context,
)
from backend.app.service.confirmation_material import (
    ConfirmationMaterial,
    build_confirmation_session_material,
    build_validated_decision_binding,
    confirmation_material_from_derived,
    resolve_execution_binding_digest,
)

_CONFIRMATION_REQUIRED_RESPONSE = "Trusted confirmation is required before forwarding this action."
_CONFIRMATION_INVALID_RESPONSE = "Trusted confirmation token is invalid or expired."
_CONFIRMATION_UNSUPPORTED_RESPONSE = (
    "Trusted confirmation is required, but the active engine does not support it."
)


@dataclass(frozen=True)
class ConfirmationResolution:
    """Outcome of trusted confirmation enforcement for one request."""

    confirmation_bound: bool = False
    confirmation_display_bound: bool = False
    confirmation_required: bool = False
    rejection_response: str | None = None
    confirmation_context: ConfirmationContext | None = None


def _required_confirmation_resolution(
    prompt: str,
    model: str,
    settings: Settings,
    request_id: str,
    evaluation: PolicyEvaluation,
    engine: PolicyEngine,
    *,
    action_intent: ActionIntent | None,
) -> ConfirmationResolution:
    return ConfirmationResolution(
        confirmation_required=True,
        rejection_response=_CONFIRMATION_REQUIRED_RESPONSE,
        confirmation_context=open_confirmation_context(
            engine,
            request_id,
            prompt,
            model,
            evaluation,
            settings,
            action_intent=action_intent,
        ),
    )


def _derived_confirmation_material(
    prompt: str,
    model: str,
    settings: Settings,
    evaluation: PolicyEvaluation,
    runtime_binding_hash: str,
    engine: PolicyEngine,
    *,
    action_intent: ActionIntent,
) -> ConfirmationMaterial:
    decision_binding = build_validated_decision_binding(
        prompt,
        model,
        settings.confirmation_target,
        evaluation.route,
        evaluation.risk_source,
        settings.endpoint_trust_level,
    )
    execution_binding_digest = resolve_execution_binding_digest(evaluation)
    derived_material = engine.derive_confirmation_material(
        settings.confirmation_target,
        runtime_binding_hash,
        decision_binding=decision_binding,
        decision_binding_digest=build_decision_binding_digest(decision_binding),
        action_intent=action_intent,
        prompt_observation=observe_prompt_for_action(prompt, action_intent),
        execution_binding_digest=execution_binding_digest,
        execution_input_hash=evaluation.execution_input_hash,
        execution_proof=evaluation.execution_proof,
    )
    return confirmation_material_from_derived(
        settings.confirmation_target,
        derived_material.action_digest,
        derived_material.action_summary,
        derived_material.display_hash,
        derived_material.decision_binding,
        derived_material.decision_binding_digest,
        derived_material.intent_binding,
        runtime_binding_hash=runtime_binding_hash,
        execution_binding=derived_material.execution_binding,
        execution_binding_digest=derived_material.execution_binding_digest,
        execution_lineage_digest=derived_material.execution_lineage_digest,
        intent_adjudication=derived_material.intent_adjudication,
        intent_adjudication_digest=derived_material.intent_adjudication_digest,
    )


def _resolve_confirmation_material(
    prompt: str,
    model: str,
    settings: Settings,
    evaluation: PolicyEvaluation,
    runtime_binding_hash: str,
    engine: PolicyEngine,
    *,
    action_intent: ActionIntent | None,
) -> ConfirmationMaterial:
    if action_intent is not None and engine.supports_trusted_confirmation_material():
        return _derived_confirmation_material(
            prompt,
            model,
            settings,
            evaluation,
            runtime_binding_hash,
            engine,
            action_intent=action_intent,
        )
    return build_confirmation_session_material(
        prompt,
        model,
        settings,
        evaluation,
        action_intent=action_intent,
    )


def resolve_confirmation(
    prompt: str,
    model: str,
    settings: Settings,
    request_id: str,
    evaluation: PolicyEvaluation,
    engine: PolicyEngine,
    *,
    action_intent: ActionIntent | None,
    session_id: str | None,
    capability: str | None,
    confirmation_token: str | None,
) -> ConfirmationResolution:
    """Resolve confirmation requirements before a request crosses the boundary."""
    if not evaluation.confirmation_required:
        return ConfirmationResolution()
    if not engine.supports_trusted_confirmation():
        return ConfirmationResolution(
            confirmation_required=True,
            rejection_response=_CONFIRMATION_UNSUPPORTED_RESPONSE,
        )
    if not (session_id and capability and confirmation_token):
        return _required_confirmation_resolution(
            prompt,
            model,
            settings,
            request_id,
            evaluation,
            engine,
            action_intent=action_intent,
        )
    if not evaluation.runtime_binding_hash:
        return ConfirmationResolution(rejection_response=_CONFIRMATION_INVALID_RESPONSE)
    runtime_binding_hash = evaluation.runtime_binding_hash
    material = _resolve_confirmation_material(
        prompt,
        model,
        settings,
        evaluation,
        runtime_binding_hash,
        engine,
        action_intent=action_intent,
    )
    confirmation_bound = engine.verify_confirmation_token(
        session_id,
        capability,
        material.action_digest,
        material.action_summary,
        material.display_hash,
        runtime_binding_hash,
        confirmation_token,
        action_intent_digest=material.intent_binding.action_intent_digest,
        egress_intent_digest=material.intent_binding.egress_intent_digest,
    )
    if not confirmation_bound:
        return ConfirmationResolution(rejection_response=_CONFIRMATION_INVALID_RESPONSE)
    runtime_evidence = engine.get_confirmation_runtime_evidence(runtime_binding_hash)
    if runtime_evidence.runtime_binding_hash != runtime_binding_hash:
        msg = "Confirmation runtime evidence does not match verified runtime binding hash"
        raise RuntimeError(msg)
    return ConfirmationResolution(
        confirmation_bound=True,
        confirmation_display_bound=True,
        confirmation_context=build_confirmation_context(
            session_id,
            capability,
            material,
            runtime_evidence=runtime_evidence,
            approval_generation=evaluation.approval_generation,
            protected_compute_witness=evaluation.protected_compute_witness,
            intent_binding=material.intent_binding,
        ),
    )
