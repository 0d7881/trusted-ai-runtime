"""Trusted confirmation helpers for the Secure World runtime."""

from __future__ import annotations

from collections.abc import Mapping
from typing import cast

from backend.app.core.action_intent import (
    ActionIntent,
    IntentAdjudication,
    validate_intent_adjudication_digest,
)
from backend.app.core.decision_binding import (
    DecisionBinding,
    build_decision_binding_digest,
    decision_binding_from_mapping,
    decision_binding_payload,
)
from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    build_execution_binding_digest,
    execution_binding_from_mapping,
)
from backend.app.policy.engine import (
    AttestationReport,
    ConfirmationSession,
    DerivedConfirmationMaterial,
    IssuedConfirmation,
)
from backend.app.policy.tee_runtime.intent import (
    intent_adjudication_from_mapping,
    parse_trusted_intent_material_response,
    serialize_action_intent,
    serialize_intent_adjudication,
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
        _build_open_session_request(
            request_id=request_id,
            target=target,
            rights=rights,
            action_digest=action_digest,
            action_summary=action_summary,
            display_hash=display_hash,
            decision_binding=decision_binding,
            decision_binding_digest=decision_binding_digest,
            action_intent=action_intent,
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
    return _confirmation_session_from_response(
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

    request: dict[str, object] = {
        "session_id": session_id,
        "capability": capability,
        "action_digest": action_digest,
        "action_summary": action_summary,
        "display_hash": display_hash,
        "runtime_binding_hash": runtime_binding_hash,
    }
    if action_intent_digest is not None:
        request["action_intent_digest"] = action_intent_digest
    if egress_intent_digest is not None:
        request["egress_intent_digest"] = egress_intent_digest
    response = client.request_json(CMD_ISSUE_CONFIRM, request)
    token = str(response.get("token", ""))
    if not token:
        msg = "TA did not return a confirmation token"
        raise RuntimeError(msg)
    response_decision_binding, response_decision_binding_digest = _parse_bound_decision_binding(
        response
    )
    response_intent_adjudication, response_intent_adjudication_digest = (
        _parse_bound_intent_adjudication(response)
    )
    response_execution_binding, response_execution_binding_digest = _parse_bound_execution_binding(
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
        execution_lineage_digest=_parse_execution_lineage_digest(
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

    request: dict[str, object] = {
        "session_id": session_id,
        "capability": capability,
        "action_digest": action_digest,
        "action_summary": action_summary,
        "display_hash": display_hash,
        "runtime_binding_hash": runtime_binding_hash,
        "token": token,
    }
    if action_intent_digest is not None:
        request["action_intent_digest"] = action_intent_digest
    if egress_intent_digest is not None:
        request["egress_intent_digest"] = egress_intent_digest
    response = client.request_json(CMD_VERIFY_CONFIRM, request)
    return bool(response.get("valid"))


def derive_confirmation_material(
    client: TASocketClient,
    target: str,
    runtime_binding_hash: str,
    *,
    decision_binding: DecisionBinding,
    decision_binding_digest: str,
    action_intent: ActionIntent,
    execution_binding_digest: str | None = None,
    execution_input_hash: str | None = None,
    execution_proof: str | None = None,
) -> DerivedConfirmationMaterial:
    """Derive canonical approval material inside the TA."""

    response = client.request_json(
        CMD_DERIVE_CONFIRMATION_MATERIAL,
        _build_derive_request(
            target=target,
            decision_binding=decision_binding,
            decision_binding_digest=decision_binding_digest,
            runtime_binding_hash=runtime_binding_hash,
            action_intent=action_intent,
            execution_binding_digest=execution_binding_digest,
            execution_input_hash=execution_input_hash,
            execution_proof=execution_proof,
        ),
    )
    material = _parse_derived_confirmation_material(response)
    if material is None:
        msg = "TA did not return derived confirmation material"
        raise RuntimeError(msg)
    return material


def _build_open_session_request(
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
            _build_derive_request(
                target=target,
                decision_binding=decision_binding,
                decision_binding_digest=decision_binding_digest,
                runtime_binding_hash=runtime_binding_hash,
                action_intent=action_intent,
                execution_binding_digest=execution_binding_digest,
                execution_input_hash=execution_input_hash,
                execution_proof=execution_proof,
            )
        )
        return request
    _apply_legacy_open_session_request(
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


def _apply_legacy_open_session_request(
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


def _confirmation_session_from_response(
    response: Mapping[str, object],
    *,
    target: str,
    rights: tuple[str, ...],
    measurement: str | None,
    attestation: AttestationReport,
) -> ConfirmationSession:
    session_id = str(response.get("session_id", ""))
    capability = str(response.get("capability", ""))
    if not session_id or not capability:
        msg = "TA did not return a valid confirmation session"
        raise RuntimeError(msg)
    expires_at_raw = response.get("expires_at")
    response_measurement = response.get("measurement")
    if response_measurement is not None and not isinstance(response_measurement, str):
        msg = "TA returned an invalid confirmation measurement"
        raise RuntimeError(msg)
    response_runtime_binding_hash = response.get("runtime_binding_hash")
    if not isinstance(response_runtime_binding_hash, str) or not response_runtime_binding_hash:
        msg = "TA did not return a valid confirmation runtime binding hash"
        raise RuntimeError(msg)
    material = _parse_derived_confirmation_material(response)
    response_decision_binding, response_decision_binding_digest = _parse_bound_decision_binding(
        response
    )
    response_execution_binding, response_execution_binding_digest = _parse_bound_execution_binding(
        response
    )
    return ConfirmationSession(
        session_id=session_id,
        capability=capability,
        target=target,
        rights=rights,
        measurement=response_measurement or measurement,
        attestation=attestation,
        expires_at=int(cast(int | str, expires_at_raw)) if expires_at_raw is not None else None,
        runtime_binding_hash=response_runtime_binding_hash,
        action_digest=material.action_digest if material is not None else None,
        action_summary=material.action_summary if material is not None else None,
        display_hash=material.display_hash if material is not None else None,
        decision_binding=(
            material.decision_binding if material is not None else response_decision_binding
        ),
        decision_binding_digest=(
            material.decision_binding_digest
            if material is not None
            else response_decision_binding_digest
        ),
        intent_binding=material.intent_binding if material is not None else None,
        intent_adjudication=material.intent_adjudication if material is not None else None,
        intent_adjudication_digest=(
            material.intent_adjudication_digest if material is not None else None
        ),
        execution_binding=response_execution_binding,
        execution_binding_digest=response_execution_binding_digest,
        execution_lineage_digest=(
            material.execution_lineage_digest if material is not None else None
        ),
    )


def _build_derive_request(
    *,
    target: str,
    decision_binding: DecisionBinding | None,
    decision_binding_digest: str | None,
    runtime_binding_hash: str | None,
    action_intent: ActionIntent,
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
        "action_intent": serialize_action_intent(action_intent),
    }
    if execution_binding_digest is not None:
        request["execution_binding_digest"] = execution_binding_digest
    if execution_input_hash is not None:
        request["execution_input_hash"] = execution_input_hash
    if execution_proof is not None:
        request["execution_proof"] = execution_proof
    return request


def _parse_derived_confirmation_material(
    response: Mapping[str, object],
) -> DerivedConfirmationMaterial | None:
    action_digest = response.get("action_digest")
    action_summary = response.get("action_summary")
    display_hash = response.get("display_hash")
    if action_digest is None and action_summary is None and display_hash is None:
        return None
    if (
        not isinstance(action_digest, str)
        or not isinstance(action_summary, str)
        or not isinstance(display_hash, str)
    ):
        msg = "TA returned incomplete confirmation material"
        raise RuntimeError(msg)
    trusted_intent_material = parse_trusted_intent_material_response(response)
    execution_binding, execution_binding_digest = _parse_bound_execution_binding(response)
    decision_binding, decision_binding_digest = _parse_bound_decision_binding(response)
    if decision_binding is None or decision_binding_digest is None:
        msg = "TA returned incomplete decision binding evidence"
        raise RuntimeError(msg)
    return DerivedConfirmationMaterial(
        action_digest=action_digest,
        action_summary=action_summary,
        display_hash=display_hash,
        decision_binding=decision_binding,
        decision_binding_digest=decision_binding_digest,
        intent_binding=trusted_intent_material.intent_binding,
        intent_adjudication=trusted_intent_material.intent_adjudication,
        intent_adjudication_digest=trusted_intent_material.intent_adjudication_digest,
        execution_binding=execution_binding,
        execution_binding_digest=execution_binding_digest,
        execution_lineage_digest=_parse_execution_lineage_digest(
            response,
            execution_binding=execution_binding,
            has_intent_adjudication=trusted_intent_material.intent_adjudication is not None,
        ),
    )


def _parse_bound_decision_binding(
    response: Mapping[str, object],
) -> tuple[DecisionBinding | None, str | None]:
    decision_binding_raw = response.get("decision_binding")
    decision_binding_digest_raw = response.get("decision_binding_digest")
    if decision_binding_raw is None and decision_binding_digest_raw is None:
        return None, None
    if not isinstance(decision_binding_raw, Mapping) or not isinstance(
        decision_binding_digest_raw,
        str,
    ):
        msg = "TA returned incomplete decision binding evidence"
        raise RuntimeError(msg)
    decision_binding = decision_binding_from_mapping(decision_binding_raw)
    computed_digest = build_decision_binding_digest(decision_binding)
    if computed_digest != decision_binding_digest_raw:
        msg = "TA returned inconsistent decision binding digest"
        raise RuntimeError(msg)
    return decision_binding, decision_binding_digest_raw


def _parse_bound_execution_binding(
    response: Mapping[str, object],
) -> tuple[ExecutionBinding | None, str | None]:
    execution_binding_raw = response.get("execution_binding")
    execution_binding_digest_raw = response.get("execution_binding_digest")
    if execution_binding_raw is None and execution_binding_digest_raw is None:
        return None, None
    if not isinstance(execution_binding_raw, Mapping) or not isinstance(
        execution_binding_digest_raw, str
    ):
        msg = "TA returned incomplete execution binding evidence"
        raise RuntimeError(msg)
    execution_binding = execution_binding_from_mapping(execution_binding_raw)
    computed_digest = build_execution_binding_digest(execution_binding)
    if computed_digest != execution_binding_digest_raw:
        msg = "TA returned inconsistent execution binding digest"
        raise RuntimeError(msg)
    return execution_binding, execution_binding_digest_raw


def _parse_bound_intent_adjudication(
    response: Mapping[str, object],
) -> tuple[IntentAdjudication | None, str | None]:
    adjudication_raw = response.get("intent_adjudication")
    adjudication_digest_raw = response.get("intent_adjudication_digest")
    if adjudication_raw is None and adjudication_digest_raw is None:
        return None, None
    if not isinstance(adjudication_raw, Mapping) or not isinstance(adjudication_digest_raw, str):
        msg = "TA returned malformed intent adjudication evidence"
        raise RuntimeError(msg)
    adjudication = intent_adjudication_from_mapping(adjudication_raw)
    validate_intent_adjudication_digest(adjudication, adjudication_digest_raw)
    return adjudication, adjudication_digest_raw


def _parse_execution_lineage_digest(
    response: Mapping[str, object],
    *,
    execution_binding: ExecutionBinding | None,
    has_intent_adjudication: bool,
) -> str | None:
    execution_lineage_digest_raw = response.get("execution_lineage_digest")
    if execution_lineage_digest_raw is None:
        if (
            execution_binding is not None
            and execution_binding.input_origin == ExecutionInputOrigin.SHARED_BUFFER
            and has_intent_adjudication
        ):
            msg = "TA did not return shared-buffer execution lineage evidence"
            raise RuntimeError(msg)
        return None
    if not isinstance(execution_lineage_digest_raw, str) or not execution_lineage_digest_raw:
        msg = "TA returned malformed execution lineage digest"
        raise RuntimeError(msg)
    if (
        execution_binding is None
        or execution_binding.input_origin != ExecutionInputOrigin.SHARED_BUFFER
        or not has_intent_adjudication
    ):
        msg = "TA returned execution lineage digest outside the structured shared-buffer flow"
        raise RuntimeError(msg)
    return execution_lineage_digest_raw
