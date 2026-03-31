"""Trusted confirmation helpers for the Secure World runtime."""

from __future__ import annotations

from backend.app.core.action_intent import (
    ActionIntent,
    IntentAdjudication,
    PromptObservation,
)
from backend.app.core.decision_binding import DecisionBinding
from backend.app.policy.engine import (
    AttestationReport,
    ConfirmationSession,
    DerivedConfirmationMaterial,
    IssuedConfirmation,
)
from backend.app.policy.tee_runtime.confirmation_requests import (
    build_derive_request,
    build_open_session_request,
)
from backend.app.policy.tee_runtime.confirmation_responses import (
    confirmation_session_from_response,
    parse_bound_decision_binding,
    parse_bound_execution_binding,
    parse_bound_intent_adjudication,
    parse_derived_confirmation_material,
    parse_execution_lineage_digest,
)
from backend.app.policy.tee_runtime.protocol import (
    CMD_DERIVE_CONFIRMATION_MATERIAL,
    CMD_DISCARD_SESSION,
    CMD_ISSUE_CONFIRM,
    CMD_OPEN_SESSION,
    CMD_VERIFY_CONFIRM,
)
from backend.app.policy.tee_runtime.transport import TASocketClient


def open_confirmation_session(
    client: TASocketClient,
    request_id: str,
    target: str,
    rights: tuple[str, ...],
    measurement: str | None,
    attestation: AttestationReport,
    *,
    action_digest: str | None = None,
    action_summary: str | None = None,
    display_hash: str | None = None,
    decision_binding: DecisionBinding | None = None,
    decision_binding_digest: str | None = None,
    action_intent: ActionIntent | None = None,
    prompt_observation: PromptObservation | None = None,
    runtime_binding_hash: str | None = None,
    action_intent_digest: str | None = None,
    egress_intent_digest: str | None = None,
    intent_adjudication: IntentAdjudication | None = None,
    intent_adjudication_digest: str | None = None,
    execution_binding_digest: str | None = None,
    execution_input_hash: str | None = None,
    execution_proof: str | None = None,
) -> ConfirmationSession:
    """Open a trusted confirmation session inside the runtime."""
    response = client.request_json(
        CMD_OPEN_SESSION,
        build_open_session_request(
            request_id=request_id,
            target=target,
            rights=rights,
            action_digest=action_digest,
            action_summary=action_summary,
            display_hash=display_hash,
            decision_binding=decision_binding,
            decision_binding_digest=decision_binding_digest,
            action_intent=action_intent,
            prompt_observation=prompt_observation,
            runtime_binding_hash=runtime_binding_hash,
            action_intent_digest=action_intent_digest,
            egress_intent_digest=egress_intent_digest,
            intent_adjudication=intent_adjudication,
            intent_adjudication_digest=intent_adjudication_digest,
            execution_binding_digest=execution_binding_digest,
            execution_input_hash=execution_input_hash,
            execution_proof=execution_proof,
        ),
    )
    return confirmation_session_from_response(
        response,
        target=target,
        rights=rights,
        measurement=measurement,
        attestation=attestation,
    )


def discard_confirmation_session(
    client: TASocketClient,
    session_id: str,
    capability: str,
) -> None:
    """Discard one trusted confirmation session inside the runtime."""
    client.request_json(
        CMD_DISCARD_SESSION,
        {
            "session_id": session_id,
            "capability": capability,
        },
    )


def _confirmation_token_request(
    *,
    session_id: str,
    capability: str,
    action_digest: str,
    action_summary: str,
    display_hash: str,
    runtime_binding_hash: str,
    token: str | None = None,
    action_intent_digest: str | None = None,
    egress_intent_digest: str | None = None,
) -> dict[str, object]:
    request: dict[str, object] = {
        "session_id": session_id,
        "capability": capability,
        "action_digest": action_digest,
        "action_summary": action_summary,
        "display_hash": display_hash,
        "runtime_binding_hash": runtime_binding_hash,
    }
    if token is not None:
        request["token"] = token
    if action_intent_digest is not None:
        request["action_intent_digest"] = action_intent_digest
    if egress_intent_digest is not None:
        request["egress_intent_digest"] = egress_intent_digest
    return request


def issue_confirmation_token(
    client: TASocketClient,
    session_id: str,
    capability: str,
    action_digest: str,
    action_summary: str,
    display_hash: str,
    runtime_binding_hash: str,
    *,
    action_intent_digest: str | None = None,
    egress_intent_digest: str | None = None,
) -> IssuedConfirmation:
    """Issue one confirmation token for a bound action."""
    response = client.request_json(
        CMD_ISSUE_CONFIRM,
        _confirmation_token_request(
            session_id=session_id,
            capability=capability,
            action_digest=action_digest,
            action_summary=action_summary,
            display_hash=display_hash,
            runtime_binding_hash=runtime_binding_hash,
            action_intent_digest=action_intent_digest,
            egress_intent_digest=egress_intent_digest,
        ),
    )
    token = str(response.get("token", ""))
    if not token:
        msg = "TA did not return a confirmation token"
        raise RuntimeError(msg)
    response_decision_binding, response_decision_binding_digest = parse_bound_decision_binding(
        response
    )
    response_intent_adjudication, response_intent_adjudication_digest = (
        parse_bound_intent_adjudication(response)
    )
    response_execution_binding, response_execution_binding_digest = parse_bound_execution_binding(
        response
    )
    return IssuedConfirmation(
        token=token,
        decision_binding=response_decision_binding,
        decision_binding_digest=response_decision_binding_digest,
        intent_adjudication=response_intent_adjudication,
        intent_adjudication_digest=response_intent_adjudication_digest,
        execution_binding=response_execution_binding,
        execution_binding_digest=response_execution_binding_digest,
        execution_lineage_digest=parse_execution_lineage_digest(
            response,
            execution_binding=response_execution_binding,
            has_intent_adjudication=response_intent_adjudication is not None,
        ),
    )


def verify_confirmation_token(
    client: TASocketClient,
    session_id: str,
    capability: str,
    action_digest: str,
    action_summary: str,
    display_hash: str,
    runtime_binding_hash: str,
    token: str,
    *,
    action_intent_digest: str | None = None,
    egress_intent_digest: str | None = None,
) -> bool:
    """Verify one confirmation token for a bound action."""
    response = client.request_json(
        CMD_VERIFY_CONFIRM,
        _confirmation_token_request(
            session_id=session_id,
            capability=capability,
            action_digest=action_digest,
            action_summary=action_summary,
            display_hash=display_hash,
            runtime_binding_hash=runtime_binding_hash,
            token=token,
            action_intent_digest=action_intent_digest,
            egress_intent_digest=egress_intent_digest,
        ),
    )
    return bool(response.get("valid"))


def derive_confirmation_material(
    client: TASocketClient,
    target: str,
    runtime_binding_hash: str,
    *,
    decision_binding: DecisionBinding,
    decision_binding_digest: str,
    action_intent: ActionIntent,
    prompt_observation: PromptObservation | None = None,
    execution_binding_digest: str | None = None,
    execution_input_hash: str | None = None,
    execution_proof: str | None = None,
) -> DerivedConfirmationMaterial:
    """Derive canonical approval material inside the TA."""
    response = client.request_json(
        CMD_DERIVE_CONFIRMATION_MATERIAL,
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
        ),
    )
    material = parse_derived_confirmation_material(response)
    if material is None:
        msg = "TA did not return derived confirmation material"
        raise RuntimeError(msg)
    return material
