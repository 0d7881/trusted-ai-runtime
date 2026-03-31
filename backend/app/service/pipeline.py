"""Trusted AI runtime request pipeline."""

from __future__ import annotations

import time

from backend.app.core.action_intent import ActionIntent, IntentAdjudication, IntentBinding
from backend.app.core.config import Settings
from backend.app.core.decision_binding import DecisionBinding
from backend.app.core.execution_binding import ExecutionBinding, ProtectedComputeWitness
from backend.app.core.types import OutputAction, RiskLevel, RouteDecision
from backend.app.policy.engine import PolicyEngine, get_engine
from backend.app.service.chat_audit import log_chat_event
from backend.app.service.chat_confirmation import ConfirmationResolution, resolve_confirmation
from backend.app.service.chat_execution import (
    GovernedResponse,
    PreparedPrompt,
    generate_model_response,
    govern_output,
    prepare_prompt,
)
from backend.app.service.chat_models import ConfirmationContext, PipelineResult
from backend.app.service.confirmation import (
    PolicyEvaluation,
    SecureInferenceUnavailableError,
    evaluate_policy,
)
from backend.app.service.confirmation_material import (
    ConfirmationMaterial,
    build_confirmation_material,
    confirmation_material_from_context,
)
from backend.app.service.runtime_status import (
    get_attestation_status,
    get_component_status,
    get_measurement_log_status,
    get_validation_runtime_status,
)

_BLOCKED_RESPONSE = "Request blocked: input violates security policy."


async def process_chat(
    prompt: str,
    model: str,
    settings: Settings,
    request_id: str,
    *,
    action_intent: ActionIntent | None = None,
    session_id: str | None = None,
    capability: str | None = None,
    confirmation_token: str | None = None,
) -> PipelineResult:
    """Run a user prompt through the trusted AI pipeline."""
    start = time.monotonic()
    engine = get_engine(settings)
    evaluation = evaluate_policy(prompt, settings, engine, action_intent=action_intent)
    if evaluation.route == RouteDecision.REJECT:
        return await _reject_with_audit(
            settings,
            engine,
            evaluation,
            request_id,
            model,
            prompt,
            _BLOCKED_RESPONSE,
            elapsed_ms=(time.monotonic() - start) * 1000,
            action_intent=action_intent,
        )

    confirmation = resolve_confirmation(
        prompt,
        model,
        settings,
        request_id,
        evaluation,
        engine,
        action_intent=action_intent,
        session_id=session_id,
        capability=capability,
        confirmation_token=confirmation_token,
    )
    if confirmation.rejection_response is not None:
        return await _reject_with_audit(
            settings,
            engine,
            evaluation,
            request_id,
            model,
            prompt,
            confirmation.rejection_response,
            elapsed_ms=(time.monotonic() - start) * 1000,
            action_intent=action_intent,
            confirmation_required=confirmation.confirmation_required,
            confirmation_context=confirmation.confirmation_context,
        )

    return await _execute_allowed_chat(
        prompt,
        model,
        settings,
        request_id,
        engine,
        evaluation,
        confirmation,
        action_intent,
        start,
    )


def _build_result(
    evaluation: PolicyEvaluation,
    *,
    route: RouteDecision,
    risk_level: RiskLevel,
    response: str,
    redaction_applied: bool = False,
    redaction_count: int = 0,
    redacted_types: tuple[str, ...] = (),
    output_filtered: bool = False,
    output_risk: RiskLevel = RiskLevel.NORMAL,
    output_action: OutputAction = OutputAction.ALLOW,
    confirmation_required: bool = False,
    confirmation_bound: bool = False,
    confirmation_display_bound: bool = False,
    approval_generation: int | None = None,
    protected_compute_witness: ProtectedComputeWitness | None = None,
    confirmation_context: ConfirmationContext | None = None,
    decision_binding: DecisionBinding | None = None,
    decision_binding_digest: str | None = None,
    intent_binding: IntentBinding | None = None,
    execution_binding: ExecutionBinding | None = None,
    execution_binding_digest: str | None = None,
    intent_adjudication: IntentAdjudication | None = None,
    intent_adjudication_digest: str | None = None,
) -> PipelineResult:
    return PipelineResult(
        route=route,
        risk_level=risk_level,
        response=response,
        redaction_applied=redaction_applied,
        redaction_count=redaction_count,
        redacted_types=redacted_types,
        output_filtered=output_filtered,
        output_risk=output_risk,
        output_action=output_action,
        confirmation_required=confirmation_required,
        confirmation_bound=confirmation_bound,
        confirmation_display_bound=confirmation_display_bound,
        approval_generation=approval_generation,
        protected_compute_witness=protected_compute_witness,
        decision_binding=decision_binding,
        decision_binding_digest=decision_binding_digest,
        intent_binding=intent_binding,
        execution_binding=execution_binding,
        execution_binding_digest=execution_binding_digest,
        confirmation_context=confirmation_context,
        intent_adjudication=intent_adjudication,
        intent_adjudication_digest=intent_adjudication_digest,
        secure_inference_applied=evaluation.secure_inference_applied,
        secure_inference_label=evaluation.secure_inference_label,
        secure_inference_score=evaluation.secure_inference_score,
        risk_source=evaluation.risk_source,
    )


async def _reject_with_audit(
    settings: Settings,
    engine: PolicyEngine,
    evaluation: PolicyEvaluation,
    request_id: str,
    model: str,
    prompt: str,
    response: str,
    elapsed_ms: float,
    *,
    action_intent: ActionIntent | None = None,
    confirmation_required: bool = False,
    confirmation_context: ConfirmationContext | None = None,
) -> PipelineResult:
    """Reject a request and record the decision in the audit chain."""
    audit_material = _resolve_audit_material(
        prompt,
        model,
        settings,
        evaluation,
        action_intent=action_intent,
        confirmation_context=confirmation_context,
    )
    await log_chat_event(
        settings,
        engine,
        request_id,
        evaluation.risk_level,
        RouteDecision.REJECT,
        False,
        model,
        elapsed_ms,
        prompt,
        action_digest=audit_material.action_digest,
        decision_binding_digest=audit_material.decision_binding_digest,
        intent_binding=audit_material.intent_binding,
        execution_binding=audit_material.execution_binding,
        execution_binding_digest=audit_material.execution_binding_digest,
        execution_lineage_digest=audit_material.execution_lineage_digest,
        intent_adjudication=audit_material.intent_adjudication,
        intent_adjudication_digest=audit_material.intent_adjudication_digest,
    )
    return _build_result(
        evaluation,
        route=RouteDecision.REJECT,
        risk_level=evaluation.risk_level,
        response=response,
        confirmation_required=confirmation_required,
        approval_generation=(
            confirmation_context.approval_generation if confirmation_context is not None else None
        ),
        protected_compute_witness=_resolve_protected_compute_witness(
            evaluation,
            confirmation_context,
        ),
        decision_binding=_resolve_decision_binding(confirmation_context, audit_material),
        decision_binding_digest=_resolve_decision_binding_digest(
            confirmation_context,
            audit_material,
        ),
        intent_binding=_resolve_intent_binding(confirmation_context),
        execution_binding=audit_material.execution_binding,
        execution_binding_digest=audit_material.execution_binding_digest,
        intent_adjudication=_resolve_intent_adjudication(confirmation_context),
        intent_adjudication_digest=_resolve_intent_adjudication_digest(confirmation_context),
        confirmation_context=confirmation_context,
    )


async def _execute_allowed_chat(
    prompt: str,
    model: str,
    settings: Settings,
    request_id: str,
    engine: PolicyEngine,
    evaluation: PolicyEvaluation,
    confirmation: ConfirmationResolution,
    action_intent: ActionIntent | None,
    start: float,
) -> PipelineResult:
    audit_material = _resolve_audit_material(
        prompt,
        model,
        settings,
        evaluation,
        action_intent=action_intent,
        confirmation_context=confirmation.confirmation_context,
    )
    prepared_prompt, governed = await _run_allowed_chat(
        prompt,
        model,
        settings,
        evaluation,
        engine,
    )
    await _log_allowed_chat(
        settings,
        engine,
        request_id,
        prompt,
        model,
        evaluation,
        audit_material,
        prepared_prompt.redaction_applied,
        start,
    )
    return _build_allowed_chat_result(
        evaluation,
        confirmation,
        audit_material,
        prepared_prompt.redaction_applied,
        prepared_prompt.redaction_count,
        prepared_prompt.redacted_types,
        governed.output_filtered,
        governed.output_risk,
        governed.output_action,
        governed.response_text,
    )


async def _run_allowed_chat(
    prompt: str,
    model: str,
    settings: Settings,
    evaluation: PolicyEvaluation,
    engine: PolicyEngine,
) -> tuple[PreparedPrompt, GovernedResponse]:
    prepared_prompt = prepare_prompt(prompt, evaluation.route, engine)
    response_text = await generate_model_response(prepared_prompt.llm_prompt, model, settings)
    return prepared_prompt, govern_output(response_text, prompt, engine)


async def _log_allowed_chat(
    settings: Settings,
    engine: PolicyEngine,
    request_id: str,
    prompt: str,
    model: str,
    evaluation: PolicyEvaluation,
    audit_material: ConfirmationMaterial,
    redaction_applied: bool,
    start: float,
) -> None:
    await log_chat_event(
        settings,
        engine,
        request_id,
        evaluation.risk_level,
        evaluation.route,
        redaction_applied,
        model,
        (time.monotonic() - start) * 1000,
        prompt,
        action_digest=audit_material.action_digest,
        decision_binding_digest=audit_material.decision_binding_digest,
        intent_binding=audit_material.intent_binding,
        execution_binding=audit_material.execution_binding,
        execution_binding_digest=audit_material.execution_binding_digest,
        execution_lineage_digest=audit_material.execution_lineage_digest,
        intent_adjudication=audit_material.intent_adjudication,
        intent_adjudication_digest=audit_material.intent_adjudication_digest,
    )


def _build_allowed_chat_result(
    evaluation: PolicyEvaluation,
    confirmation: ConfirmationResolution,
    audit_material: ConfirmationMaterial,
    redaction_applied: bool,
    redaction_count: int,
    redacted_types: tuple[str, ...],
    output_filtered: bool,
    output_risk: RiskLevel,
    output_action: OutputAction,
    response_text: str,
) -> PipelineResult:
    return _build_result(
        evaluation,
        route=evaluation.route,
        risk_level=evaluation.risk_level,
        response=response_text,
        redaction_applied=redaction_applied,
        redaction_count=redaction_count,
        redacted_types=redacted_types,
        output_filtered=output_filtered,
        output_risk=output_risk,
        output_action=output_action,
        confirmation_bound=confirmation.confirmation_bound,
        confirmation_display_bound=confirmation.confirmation_display_bound,
        approval_generation=_resolve_approval_generation(
            evaluation,
            confirmation.confirmation_context,
        ),
        protected_compute_witness=_resolve_protected_compute_witness(
            evaluation,
            confirmation.confirmation_context,
        ),
        decision_binding=_resolve_decision_binding(
            confirmation.confirmation_context,
            audit_material,
        ),
        decision_binding_digest=_resolve_decision_binding_digest(
            confirmation.confirmation_context,
            audit_material,
        ),
        intent_binding=_resolve_intent_binding(confirmation.confirmation_context),
        execution_binding=audit_material.execution_binding,
        execution_binding_digest=audit_material.execution_binding_digest,
        intent_adjudication=_resolve_intent_adjudication(confirmation.confirmation_context),
        intent_adjudication_digest=_resolve_intent_adjudication_digest(
            confirmation.confirmation_context
        ),
        confirmation_context=confirmation.confirmation_context,
    )


def _resolve_approval_generation(
    evaluation: PolicyEvaluation,
    confirmation_context: ConfirmationContext | None,
) -> int | None:
    if confirmation_context is not None:
        return confirmation_context.approval_generation
    return evaluation.approval_generation


def _resolve_protected_compute_witness(
    evaluation: PolicyEvaluation,
    confirmation_context: ConfirmationContext | None,
) -> ProtectedComputeWitness | None:
    if confirmation_context is not None:
        return confirmation_context.protected_compute_witness
    return evaluation.protected_compute_witness


def _resolve_intent_binding(
    confirmation_context: ConfirmationContext | None,
) -> IntentBinding | None:
    if confirmation_context is None:
        return None
    return confirmation_context.intent_binding


def _resolve_intent_adjudication(
    confirmation_context: ConfirmationContext | None,
) -> IntentAdjudication | None:
    if confirmation_context is None:
        return None
    return confirmation_context.intent_adjudication


def _resolve_intent_adjudication_digest(
    confirmation_context: ConfirmationContext | None,
) -> str | None:
    if confirmation_context is None:
        return None
    return confirmation_context.intent_adjudication_digest


def _resolve_decision_binding(
    confirmation_context: ConfirmationContext | None,
    audit_material: ConfirmationMaterial,
) -> DecisionBinding:
    if confirmation_context is not None and confirmation_context.decision_binding is not None:
        return confirmation_context.decision_binding
    return audit_material.decision_binding


def _resolve_decision_binding_digest(
    confirmation_context: ConfirmationContext | None,
    audit_material: ConfirmationMaterial,
) -> str | None:
    if (
        confirmation_context is not None
        and confirmation_context.decision_binding_digest is not None
    ):
        return confirmation_context.decision_binding_digest
    return audit_material.decision_binding_digest


def _resolve_audit_material(
    prompt: str,
    model: str,
    settings: Settings,
    evaluation: PolicyEvaluation,
    *,
    action_intent: ActionIntent | None,
    confirmation_context: ConfirmationContext | None,
) -> ConfirmationMaterial:
    if (
        confirmation_context is not None
        and confirmation_context.intent_binding is not None
        and confirmation_context.decision_binding is not None
        and confirmation_context.decision_binding_digest is not None
    ):
        return confirmation_material_from_context(confirmation_context)
    return build_confirmation_material(
        prompt,
        model,
        settings,
        evaluation,
        action_intent=action_intent,
    )


__all__ = [
    "ConfirmationContext",
    "PipelineResult",
    "SecureInferenceUnavailableError",
    "get_attestation_status",
    "get_component_status",
    "get_measurement_log_status",
    "get_validation_runtime_status",
    "process_chat",
]
