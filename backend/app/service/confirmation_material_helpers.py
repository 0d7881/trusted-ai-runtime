"""Pure helpers shared by trusted confirmation material flows."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Protocol

from backend.app.core.action_intent import (
    ActionIntent,
    IntentAdjudication,
    IntentBinding,
)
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
from backend.app.core.input_limits import validate_decision_binding_storage_budget
from backend.app.core.types import EndpointTrustLevel, RiskSource, RouteDecision
from backend.app.service.action_intent import (
    build_intent_binding,
    build_trusted_intent_material,
    truncate_action_summary,
)


class ConfirmationEvaluation(Protocol):
    @property
    def route(self) -> RouteDecision: ...

    @property
    def risk_source(self) -> RiskSource: ...

    @property
    def approval_generation(self) -> int | None: ...

    @property
    def intent_binding(self) -> IntentBinding | None: ...

    @property
    def intent_adjudication(self) -> IntentAdjudication | None: ...

    @property
    def intent_adjudication_digest(self) -> str | None: ...

    @property
    def execution_binding(self) -> ExecutionBinding | None: ...

    @property
    def execution_binding_digest(self) -> str | None: ...

    @property
    def execution_input_hash(self) -> str | None: ...

    @property
    def execution_proof(self) -> str | None: ...

    @property
    def runtime_binding_hash(self) -> str | None: ...

    @property
    def protected_compute_witness(self) -> ProtectedComputeWitness | None: ...


class ConfirmationInputContractError(RuntimeError):
    """Raised when confirmation inputs cannot be bound into canonical trusted evidence."""


def build_validated_decision_binding(
    prompt: str,
    model: str,
    target: str,
    route: RouteDecision,
    risk_source: RiskSource,
    trust_level: EndpointTrustLevel,
) -> DecisionBinding:
    try:
        validate_decision_binding_storage_budget(
            model,
            target=target,
            route=route,
            risk_source=risk_source,
            trust_level=trust_level,
        )
    except ValueError as exc:
        raise ConfirmationInputContractError(str(exc)) from None
    return build_decision_binding(
        prompt,
        model,
        target,
        route,
        risk_source,
        trust_level,
    )


def build_action_digest(
    decision_binding: DecisionBinding,
    *,
    display_hash: str | None = None,
    runtime_binding_hash: str | None = None,
    protected_compute_witness: ProtectedComputeWitness | None = None,
    intent_binding: IntentBinding | None = None,
    decision_binding_digest: str | None = None,
    execution_binding_digest: str | None = None,
    execution_lineage_digest: str | None = None,
    intent_adjudication_digest: str | None = None,
) -> str:
    resolved_decision_binding_digest = decision_binding_digest or build_decision_binding_digest(
        decision_binding
    )
    resolved_runtime_binding_hash = runtime_binding_hash
    if resolved_runtime_binding_hash is None and protected_compute_witness is not None:
        resolved_runtime_binding_hash = protected_compute_witness.runtime_binding_hash
    payload: dict[str, str | int] = {}
    if intent_adjudication_digest is not None:
        if intent_binding is not None and intent_binding.action_intent_digest is not None:
            payload["action_intent_digest"] = intent_binding.action_intent_digest
        if display_hash is not None:
            payload["display_hash"] = display_hash
        if intent_binding is not None and intent_binding.egress_intent_digest is not None:
            payload["egress_intent_digest"] = intent_binding.egress_intent_digest
        if execution_binding_digest is not None:
            payload["execution_binding_digest"] = execution_binding_digest
        if execution_lineage_digest is not None:
            payload["execution_lineage_digest"] = execution_lineage_digest
        payload["decision_binding_digest"] = resolved_decision_binding_digest
        payload["intent_adjudication_digest"] = intent_adjudication_digest
        if resolved_runtime_binding_hash is not None:
            payload["runtime_binding_hash"] = resolved_runtime_binding_hash
    else:
        if intent_binding is not None and intent_binding.action_intent_digest is not None:
            payload["action_intent_digest"] = intent_binding.action_intent_digest
        payload["decision_binding_digest"] = resolved_decision_binding_digest
        if display_hash is not None:
            payload["display_hash"] = display_hash
        if intent_binding is not None and intent_binding.egress_intent_digest is not None:
            payload["egress_intent_digest"] = intent_binding.egress_intent_digest
        if execution_binding_digest is not None:
            payload["execution_binding_digest"] = execution_binding_digest
        if resolved_runtime_binding_hash is not None:
            payload["runtime_binding_hash"] = resolved_runtime_binding_hash
    if protected_compute_witness is not None:
        if protected_compute_witness.buffer_epoch is not None:
            payload["secure_inference_buffer_epoch"] = protected_compute_witness.buffer_epoch
        if protected_compute_witness.encoder_load_epoch is not None:
            payload["secure_inference_encoder_load_epoch"] = (
                protected_compute_witness.encoder_load_epoch
            )
        if protected_compute_witness.encoder_measurement is not None:
            payload["secure_inference_encoder_measurement"] = (
                protected_compute_witness.encoder_measurement
            )
        if protected_compute_witness.head_load_epoch is not None:
            payload["secure_inference_head_load_epoch"] = protected_compute_witness.head_load_epoch
        if protected_compute_witness.head_measurement is not None:
            payload["secure_inference_head_measurement"] = (
                protected_compute_witness.head_measurement
            )
    return hashlib.sha256(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def build_action_summary(
    prompt: str,
    model: str,
    target: str,
    *,
    action_intent: ActionIntent | None = None,
) -> str:
    if action_intent is not None:
        return build_trusted_intent_material(action_intent).intent_binding.action_intent_summary
    normalized = re.sub(r"\s+", " ", prompt).strip()
    preview = normalized[:96]
    if len(normalized) > 96:
        preview += "..."
    return truncate_action_summary(f"{target} -> {model}: {preview}")


def resolve_intent_binding(
    evaluation: ConfirmationEvaluation,
    action_summary: str,
    *,
    action_intent: ActionIntent | None,
) -> IntentBinding:
    if evaluation.intent_binding is not None:
        return evaluation.intent_binding
    return build_intent_binding(
        action_summary,
        action_intent=action_intent,
    )


def resolve_execution_binding_digest(evaluation: ConfirmationEvaluation) -> str | None:
    if evaluation.execution_binding_digest is not None:
        return evaluation.execution_binding_digest
    if evaluation.execution_binding is None:
        return None
    return build_execution_binding_digest(evaluation.execution_binding)


def build_display_hash(action_summary: str) -> str:
    return hashlib.sha256(action_summary.encode("utf-8")).hexdigest()


def shared_buffer_lineage_required(
    execution_binding: ExecutionBinding | None,
    intent_adjudication: IntentAdjudication | None,
) -> bool:
    return (
        intent_adjudication is not None
        and execution_binding is not None
        and execution_binding.input_origin == ExecutionInputOrigin.SHARED_BUFFER
    )
