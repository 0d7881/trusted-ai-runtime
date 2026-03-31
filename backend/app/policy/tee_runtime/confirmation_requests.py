"""Trusted confirmation request builders."""

from __future__ import annotations

from backend.app.core.action_intent import (
    ActionIntent,
    IntentAdjudication,
    PromptObservation,
)
from backend.app.core.decision_binding import (
    DecisionBinding,
    decision_binding_payload,
)
from backend.app.policy.tee_runtime.intent import (
    serialize_action_intent,
    serialize_intent_adjudication,
)


def build_open_session_request(
    *,
    request_id: str,
    target: str,
    rights: tuple[str, ...],
    action_digest: str | None,
    action_summary: str | None,
    display_hash: str | None,
    decision_binding: DecisionBinding | None,
    decision_binding_digest: str | None,
    action_intent: ActionIntent | None,
    prompt_observation: PromptObservation | None,
    runtime_binding_hash: str | None,
    action_intent_digest: str | None,
    egress_intent_digest: str | None,
    intent_adjudication: IntentAdjudication | None,
    intent_adjudication_digest: str | None,
    execution_binding_digest: str | None,
    execution_input_hash: str | None,
    execution_proof: str | None,
) -> dict[str, object]:
    request: dict[str, object] = {
        "request_id": request_id,
        "target": target,
        "rights": list(rights),
    }
    if action_intent is not None:
        request.update(
            build_derive_request(
                target=target,
                decision_binding=decision_binding,
                decision_binding_digest=decision_binding_digest,
                runtime_binding_hash=runtime_binding_hash,
                action_intent=action_intent,
                prompt_observation=prompt_observation,
                execution_binding_digest=execution_binding_digest,
                execution_input_hash=execution_input_hash,
                execution_proof=execution_proof,
            )
        )
        return request
    apply_legacy_open_session_request(
        request,
        action_digest=action_digest,
        action_summary=action_summary,
        display_hash=display_hash,
        decision_binding=decision_binding,
        decision_binding_digest=decision_binding_digest,
        runtime_binding_hash=runtime_binding_hash,
        action_intent_digest=action_intent_digest,
        egress_intent_digest=egress_intent_digest,
        intent_adjudication=intent_adjudication,
        intent_adjudication_digest=intent_adjudication_digest,
        execution_binding_digest=execution_binding_digest,
        execution_input_hash=execution_input_hash,
        execution_proof=execution_proof,
    )
    return request


def apply_legacy_open_session_request(
    request: dict[str, object],
    *,
    action_digest: str | None,
    action_summary: str | None,
    display_hash: str | None,
    decision_binding: DecisionBinding | None,
    decision_binding_digest: str | None,
    runtime_binding_hash: str | None,
    action_intent_digest: str | None,
    egress_intent_digest: str | None,
    intent_adjudication: IntentAdjudication | None,
    intent_adjudication_digest: str | None,
    execution_binding_digest: str | None,
    execution_input_hash: str | None,
    execution_proof: str | None,
) -> None:
    if action_digest is not None:
        request["action_digest"] = action_digest
    if action_summary is not None:
        request["action_summary"] = action_summary
    if display_hash is not None:
        request["display_hash"] = display_hash
    if decision_binding is not None:
        request["decision_binding"] = decision_binding_payload(decision_binding)
    if decision_binding_digest is not None:
        request["decision_binding_digest"] = decision_binding_digest
    if runtime_binding_hash is not None:
        request["runtime_binding_hash"] = runtime_binding_hash
    if action_intent_digest is not None:
        request["action_intent_digest"] = action_intent_digest
    if egress_intent_digest is not None:
        request["egress_intent_digest"] = egress_intent_digest
    if intent_adjudication is not None:
        request["intent_adjudication"] = serialize_intent_adjudication(intent_adjudication)
    if intent_adjudication_digest is not None:
        request["intent_adjudication_digest"] = intent_adjudication_digest
    if execution_binding_digest is not None:
        request["execution_binding_digest"] = execution_binding_digest
    if execution_input_hash is not None:
        request["execution_input_hash"] = execution_input_hash
    if execution_proof is not None:
        request["execution_proof"] = execution_proof


def build_derive_request(
    *,
    target: str,
    decision_binding: DecisionBinding | None,
    decision_binding_digest: str | None,
    runtime_binding_hash: str | None,
    action_intent: ActionIntent,
    prompt_observation: PromptObservation | None,
    execution_binding_digest: str | None,
    execution_input_hash: str | None,
    execution_proof: str | None,
) -> dict[str, object]:
    if decision_binding is None or decision_binding_digest is None or runtime_binding_hash is None:
        msg = "Structured confirmation material derivation requires complete inputs"
        raise RuntimeError(msg)
    request: dict[str, object] = {
        "decision_binding": decision_binding_payload(decision_binding),
        "decision_binding_digest": decision_binding_digest,
        "target": target,
        "runtime_binding_hash": runtime_binding_hash,
        "action_intent": serialize_action_intent(
            action_intent,
            prompt_observation=prompt_observation,
        ),
    }
    if execution_binding_digest is not None:
        request["execution_binding_digest"] = execution_binding_digest
    if execution_input_hash is not None:
        request["execution_input_hash"] = execution_input_hash
    if execution_proof is not None:
        request["execution_proof"] = execution_proof
    return request
