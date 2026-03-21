"""Tests for canonical caller-visible confirmation proof projection."""

from __future__ import annotations

import pytest

from backend.app.core.decision_binding import build_decision_binding_digest
from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    ExecutionMode,
    ProtectedComputeWitness,
    build_execution_binding_digest,
)
from backend.app.core.types import AttestationState
from backend.app.service.action_intent import build_intent_binding
from backend.app.service.chat_models import ConfirmationContext
from backend.app.service.confirmation_material import (
    build_action_digest,
    confirmation_material_from_derived,
)
from backend.app.service.confirmation_surface import (
    approve_result_payload_from_surface,
    challenge_result_payload_from_surface,
    confirmation_required_detail_from_surface,
    confirmation_surface_from_context,
)
from backend.tests.support.action_cases import (
    CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
    CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
    CANONICAL_HIGH_RISK_ACTION_INTENT,
    CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION,
    CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST,
    CANONICAL_HIGH_RISK_ACTION_SUMMARY,
)


def _execution_binding(
    *,
    runtime_generation: int = 7,
    runtime_binding_hash: str = "de" * 32,
) -> ExecutionBinding:
    return ExecutionBinding(
        mode=ExecutionMode.APPROVAL_ONLY,
        input_origin=ExecutionInputOrigin.NONE,
        protected_components=(),
        runtime_generation=runtime_generation,
        runtime_binding_hash=runtime_binding_hash,
        encoder_measurement="11" * 32,
        head_measurement="22" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
    )


def _confirmation_context(
    *,
    action_digest: str | None = None,
    protected_compute_witness: ProtectedComputeWitness | None = None,
) -> ConfirmationContext:
    execution_binding = _execution_binding()
    decision_binding_digest = build_decision_binding_digest(
        CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING
    )
    execution_binding_digest = build_execution_binding_digest(execution_binding)
    intent_binding = build_intent_binding(
        CANONICAL_HIGH_RISK_ACTION_SUMMARY,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    resolved_action_digest = action_digest or build_action_digest(
        CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
        display_hash=CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
        runtime_binding_hash="de" * 32,
        protected_compute_witness=ProtectedComputeWitness.from_execution_binding(execution_binding),
        intent_binding=intent_binding,
        decision_binding_digest=decision_binding_digest,
        execution_binding_digest=execution_binding_digest,
        intent_adjudication_digest=CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST,
    )
    material = confirmation_material_from_derived(
        "llm.generate",
        action_digest=resolved_action_digest,
        action_summary=CANONICAL_HIGH_RISK_ACTION_SUMMARY,
        display_hash=CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
        decision_binding=CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
        decision_binding_digest=decision_binding_digest,
        intent_binding=intent_binding,
        runtime_binding_hash="de" * 32,
        execution_binding=execution_binding,
        execution_binding_digest=execution_binding_digest,
        intent_adjudication=CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION,
        intent_adjudication_digest=CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST,
    )
    return ConfirmationContext(
        target=material.target,
        action_digest=material.action_digest,
        action_summary=material.action_summary,
        display_hash=material.display_hash,
        session_id="session-1",
        capability="cap-1",
        attestation_state=AttestationState.VERIFIED,
        measurement="cd" * 32,
        evidence_type="ed25519-local-quote",
        approval_generation=7,
        runtime_binding_hash="de" * 32,
        protected_compute_witness=protected_compute_witness,
        decision_binding=material.decision_binding,
        decision_binding_digest=material.decision_binding_digest,
        intent_binding=material.intent_binding,
        execution_binding=material.execution_binding,
        execution_binding_digest=material.execution_binding_digest,
        intent_adjudication=material.intent_adjudication,
        intent_adjudication_digest=material.intent_adjudication_digest,
    )


def test_confirmation_surface_from_context_prefers_material_execution_witness() -> None:
    context = _confirmation_context(
        protected_compute_witness=ProtectedComputeWitness(
            input_origin=ExecutionInputOrigin.NONE,
            runtime_generation=99,
            runtime_binding_hash="ff" * 32,
            encoder_measurement="aa" * 32,
            head_measurement="bb" * 32,
            encoder_load_epoch=8,
            head_load_epoch=9,
        )
    )

    surface = confirmation_surface_from_context(context)

    assert surface.runtime_binding_hash == "de" * 32
    assert surface.material.execution_binding is not None
    assert surface.protected_compute_witness is not None
    assert surface.protected_compute_witness == ProtectedComputeWitness.from_execution_binding(
        surface.material.execution_binding
    )


def test_confirmation_surface_from_context_rejects_stale_action_digest() -> None:
    context = _confirmation_context()
    stale_context = ConfirmationContext(
        target=context.target,
        action_digest="ab" * 32,
        action_summary=context.action_summary,
        display_hash=context.display_hash,
        session_id=context.session_id,
        capability=context.capability,
        attestation_state=context.attestation_state,
        measurement=context.measurement,
        evidence_type=context.evidence_type,
        approval_generation=context.approval_generation,
        runtime_binding_hash=context.runtime_binding_hash,
        protected_compute_witness=context.protected_compute_witness,
        decision_binding=context.decision_binding,
        decision_binding_digest=context.decision_binding_digest,
        intent_binding=context.intent_binding,
        execution_binding=context.execution_binding,
        execution_binding_digest=context.execution_binding_digest,
        intent_adjudication=context.intent_adjudication,
        intent_adjudication_digest=context.intent_adjudication_digest,
    )

    with pytest.raises(RuntimeError, match="action digest"):
        confirmation_surface_from_context(stale_context)


def test_challenge_result_payload_from_surface_projects_one_canonical_surface() -> None:
    surface = confirmation_surface_from_context(_confirmation_context())

    payload = challenge_result_payload_from_surface(
        surface,
        input_risk=CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION.intent_risk,
        path=CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING.route,
    )

    assert payload["required"] is True
    assert payload["available"] is True
    assert payload["action_summary"] == CANONICAL_HIGH_RISK_ACTION_SUMMARY
    assert payload["target"] == "llm.generate"
    assert payload["runtime_binding_hash"] == "de" * 32
    assert payload["decision_binding"] == surface.material.decision_binding
    assert payload["execution_binding"] == surface.material.execution_binding
    assert payload["intent_adjudication"] == surface.material.intent_adjudication
    assert payload["measurement"] == "cd" * 32
    assert payload["evidence_type"] == "ed25519-local-quote"


def test_confirmation_required_detail_from_surface_projects_one_canonical_surface() -> None:
    surface = confirmation_surface_from_context(_confirmation_context())

    detail = confirmation_required_detail_from_surface(
        surface,
        message="Trusted confirmation is required before forwarding this action.",
    )

    assert detail["message"] == "Trusted confirmation is required before forwarding this action."
    assert detail["target"] == "llm.generate"
    assert detail["action_summary"] == CANONICAL_HIGH_RISK_ACTION_SUMMARY
    assert detail["runtime_binding_hash"] == "de" * 32
    assert detail["protected_compute_witness"] == {
        "input_origin": ExecutionInputOrigin.NONE,
        "runtime_generation": 7,
        "runtime_binding_hash": "de" * 32,
        "encoder_measurement": "11" * 32,
        "head_measurement": "22" * 32,
        "encoder_load_epoch": 3,
        "head_load_epoch": 4,
        "buffer_epoch": None,
    }
    assert detail["decision_binding"] is not None
    assert detail["decision_binding"]["target"] == "llm.generate"
    assert detail["execution_binding"] is not None
    assert detail["execution_binding"]["mode"] == ExecutionMode.APPROVAL_ONLY
    assert detail["intent_adjudication"] is not None
    assert (
        detail["intent_adjudication"]["intent_risk"]
        == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION.intent_risk
    )
    assert detail["measurement"] == "cd" * 32
    assert detail["evidence_type"] == "ed25519-local-quote"


def test_approve_result_payload_from_surface_projects_one_canonical_surface() -> None:
    surface = confirmation_surface_from_context(_confirmation_context())

    payload = approve_result_payload_from_surface(
        surface,
        confirmation_token="proof-1",  # noqa: S106
    )

    assert payload["session_id"] == "session-1"
    assert payload["action_digest"] == surface.material.action_digest
    assert payload["display_hash"] == CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH
    assert payload["confirmation_token"] == "proof-1"  # noqa: S105
    assert payload["attestation_state"] == AttestationState.VERIFIED
    assert payload["runtime_binding_hash"] == "de" * 32
    assert payload["protected_compute_witness"] == surface.protected_compute_witness
    assert payload["decision_binding"] == surface.material.decision_binding
    assert payload["execution_binding"] == surface.material.execution_binding
    assert payload["execution_binding_digest"] == surface.material.execution_binding_digest
