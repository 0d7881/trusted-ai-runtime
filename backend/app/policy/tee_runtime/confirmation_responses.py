"""Trusted confirmation response parsing helpers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import cast

from backend.app.core.action_intent import (
    IntentAdjudication,
    validate_intent_adjudication_digest,
)
from backend.app.core.decision_binding import (
    DecisionBinding,
    build_decision_binding_digest,
    decision_binding_from_mapping,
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
)
from backend.app.policy.tee_runtime.intent import (
    intent_adjudication_from_mapping,
    parse_trusted_intent_material_response,
)


def confirmation_session_from_response(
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
    material = parse_derived_confirmation_material(response)
    response_decision_binding, response_decision_binding_digest = parse_bound_decision_binding(
        response
    )
    response_execution_binding, response_execution_binding_digest = parse_bound_execution_binding(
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


def parse_derived_confirmation_material(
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
    execution_binding, execution_binding_digest = parse_bound_execution_binding(response)
    decision_binding, decision_binding_digest = parse_bound_decision_binding(response)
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
        execution_lineage_digest=parse_execution_lineage_digest(
            response,
            execution_binding=execution_binding,
            has_intent_adjudication=trusted_intent_material.intent_adjudication is not None,
        ),
    )


def parse_bound_decision_binding(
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


def parse_bound_execution_binding(
    response: Mapping[str, object],
) -> tuple[ExecutionBinding | None, str | None]:
    execution_binding_raw = response.get("execution_binding")
    execution_binding_digest_raw = response.get("execution_binding_digest")
    if execution_binding_raw is None and execution_binding_digest_raw is None:
        return None, None
    if not isinstance(execution_binding_raw, Mapping) or not isinstance(
        execution_binding_digest_raw,
        str,
    ):
        msg = "TA returned incomplete execution binding evidence"
        raise RuntimeError(msg)
    execution_binding = execution_binding_from_mapping(execution_binding_raw)
    computed_digest = build_execution_binding_digest(execution_binding)
    if computed_digest != execution_binding_digest_raw:
        msg = "TA returned inconsistent execution binding digest"
        raise RuntimeError(msg)
    return execution_binding, execution_binding_digest_raw


def parse_bound_intent_adjudication(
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


def parse_execution_lineage_digest(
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
