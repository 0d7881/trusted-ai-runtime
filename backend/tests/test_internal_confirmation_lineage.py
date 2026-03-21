"""Internal invariants for shared-buffer confirmation lineage."""

from __future__ import annotations

from dataclasses import replace

import pytest

from backend.app.core.config import Settings
from backend.app.core.decision_binding import build_decision_binding_digest
from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionMode,
    ProtectedComputeWitness,
    build_execution_binding_digest,
)
from backend.app.core.types import AttestationState, RiskLevel, RouteDecision
from backend.app.policy.engine import (
    AttestationReport,
    ConfirmationRuntimeEvidence,
    ConfirmationSession,
)
from backend.app.service.action_intent import build_trusted_intent_material
from backend.app.service.confirmation_material import (
    ConfirmationMaterial,
    _session_bound_confirmation_material,
    build_action_digest,
    build_confirmation_context,
    confirmation_material_from_context,
    confirmation_material_from_derived,
)
from backend.app.service.confirmation_policy import PolicyEvaluation
from backend.app.service.pipeline import _resolve_audit_material
from backend.tests.support.action_cases import (
    CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
    CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
    CANONICAL_HIGH_RISK_ACTION_INTENT,
    CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION,
    CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST,
    CANONICAL_HIGH_RISK_ACTION_MODEL,
    CANONICAL_HIGH_RISK_ACTION_PROMPT,
    CANONICAL_HIGH_RISK_ACTION_SUMMARY,
)

_TEST_RUNTIME_BINDING_HASH = "ee" * 32
_TEST_EXECUTION_LINEAGE_DIGEST = "78" * 32
_ALT_EXECUTION_LINEAGE_DIGEST = "89" * 32


def _shared_buffer_execution_binding(
    runtime_binding_hash: str = _TEST_RUNTIME_BINDING_HASH,
) -> ExecutionBinding:
    return ExecutionBinding(
        mode=ExecutionMode.SHARED_BUFFER_INFERENCE,
        runtime_generation=7,
        runtime_binding_hash=runtime_binding_hash,
        encoder_measurement="11" * 32,
        head_measurement="22" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        buffer_epoch=6,
    )


def _shared_buffer_confirmation_material(
    *,
    runtime_binding_hash: str = _TEST_RUNTIME_BINDING_HASH,
    execution_lineage_digest: str = _TEST_EXECUTION_LINEAGE_DIGEST,
) -> ConfirmationMaterial:
    trusted_intent_material = build_trusted_intent_material(CANONICAL_HIGH_RISK_ACTION_INTENT)
    execution_binding = _shared_buffer_execution_binding(runtime_binding_hash)
    decision_binding_digest = build_decision_binding_digest(
        CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING
    )
    execution_binding_digest = build_execution_binding_digest(execution_binding)
    action_digest = build_action_digest(
        CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
        display_hash=CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
        runtime_binding_hash=runtime_binding_hash,
        protected_compute_witness=ProtectedComputeWitness.from_execution_binding(execution_binding),
        intent_binding=trusted_intent_material.intent_binding,
        decision_binding_digest=decision_binding_digest,
        execution_binding_digest=execution_binding_digest,
        execution_lineage_digest=execution_lineage_digest,
        intent_adjudication_digest=CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST,
    )
    return confirmation_material_from_derived(
        "llm.generate",
        action_digest,
        CANONICAL_HIGH_RISK_ACTION_SUMMARY,
        CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
        CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
        decision_binding_digest,
        trusted_intent_material.intent_binding,
        runtime_binding_hash=runtime_binding_hash,
        execution_binding=execution_binding,
        execution_binding_digest=execution_binding_digest,
        execution_lineage_digest=execution_lineage_digest,
        intent_adjudication=CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION,
        intent_adjudication_digest=CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST,
    )


def _runtime_evidence(
    runtime_binding_hash: str = _TEST_RUNTIME_BINDING_HASH,
) -> ConfirmationRuntimeEvidence:
    return ConfirmationRuntimeEvidence(
        attestation_state=AttestationState.VERIFIED,
        runtime_binding_hash=runtime_binding_hash,
        measurement="cd" * 32,
        evidence_type="ed25519-local-quote",
    )


def _session_for_material(
    material: ConfirmationMaterial,
    *,
    execution_lineage_digest: str | None = _TEST_EXECUTION_LINEAGE_DIGEST,
) -> ConfirmationSession:
    report = AttestationReport(
        state=AttestationState.VERIFIED,
        measurement="cd" * 32,
        evidence_type="ed25519-local-quote",
        message="verified",
    )
    return ConfirmationSession(
        session_id="session-1",
        capability="cap-1",
        target=material.target,
        rights=("confirm", "invoke"),
        measurement=report.measurement,
        attestation=report,
        runtime_binding_hash=_TEST_RUNTIME_BINDING_HASH,
        action_digest=material.action_digest,
        action_summary=material.action_summary,
        display_hash=material.display_hash,
        decision_binding=material.decision_binding,
        decision_binding_digest=material.decision_binding_digest,
        intent_binding=material.intent_binding,
        intent_adjudication=material.intent_adjudication,
        intent_adjudication_digest=material.intent_adjudication_digest,
        execution_binding=material.execution_binding,
        execution_binding_digest=material.execution_binding_digest,
        execution_lineage_digest=execution_lineage_digest,
    )


def test_build_confirmation_context_preserves_shared_buffer_lineage() -> None:
    material = _shared_buffer_confirmation_material()

    context = build_confirmation_context(
        "session-1",
        "cap-1",
        material,
        runtime_evidence=_runtime_evidence(),
        approval_generation=7,
    )
    rebuilt = confirmation_material_from_context(context)

    assert context.execution_lineage_digest == _TEST_EXECUTION_LINEAGE_DIGEST
    assert rebuilt.execution_lineage_digest == _TEST_EXECUTION_LINEAGE_DIGEST
    assert rebuilt.action_digest == material.action_digest


def test_build_confirmation_context_rejects_missing_shared_buffer_lineage() -> None:
    material = _shared_buffer_confirmation_material()
    material_without_lineage = replace(
        material,
        action_digest=build_action_digest(
            material.decision_binding,
            display_hash=material.display_hash,
            runtime_binding_hash=_TEST_RUNTIME_BINDING_HASH,
            protected_compute_witness=ProtectedComputeWitness.from_execution_binding(
                material.execution_binding
            ),
            intent_binding=material.intent_binding,
            decision_binding_digest=material.decision_binding_digest,
            execution_binding_digest=material.execution_binding_digest,
            intent_adjudication_digest=material.intent_adjudication_digest,
        ),
        execution_lineage_digest=None,
    )

    with pytest.raises(RuntimeError, match="execution lineage"):
        build_confirmation_context(
            "session-1",
            "cap-1",
            material_without_lineage,
            runtime_evidence=_runtime_evidence(),
            approval_generation=7,
        )


def test_session_bound_confirmation_material_requires_session_lineage() -> None:
    material = _shared_buffer_confirmation_material()
    session = _session_for_material(material, execution_lineage_digest=None)

    with pytest.raises(RuntimeError, match="session-bound execution lineage"):
        _session_bound_confirmation_material(material, session)


def test_session_bound_confirmation_material_rejects_conflicting_lineage() -> None:
    material = _shared_buffer_confirmation_material()
    session = _session_for_material(
        material,
        execution_lineage_digest=_ALT_EXECUTION_LINEAGE_DIGEST,
    )

    with pytest.raises(RuntimeError, match="session-bound execution lineage"):
        _session_bound_confirmation_material(material, session)


def test_resolve_audit_material_rebuilds_context_with_lineage_validation() -> None:
    material = _shared_buffer_confirmation_material()
    context = build_confirmation_context(
        "session-1",
        "cap-1",
        material,
        runtime_evidence=_runtime_evidence(),
        approval_generation=7,
    )
    evaluation = PolicyEvaluation(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        confirmation_required=True,
    )

    resolved_material = _resolve_audit_material(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        Settings(),
        evaluation,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        confirmation_context=context,
    )

    assert resolved_material.execution_lineage_digest == _TEST_EXECUTION_LINEAGE_DIGEST
    assert resolved_material.action_digest == material.action_digest

    invalid_context = replace(
        context,
        action_digest=build_action_digest(
            material.decision_binding,
            display_hash=material.display_hash,
            runtime_binding_hash=_TEST_RUNTIME_BINDING_HASH,
            protected_compute_witness=ProtectedComputeWitness.from_execution_binding(
                material.execution_binding
            ),
            intent_binding=material.intent_binding,
            decision_binding_digest=material.decision_binding_digest,
            execution_binding_digest=material.execution_binding_digest,
            intent_adjudication_digest=material.intent_adjudication_digest,
        ),
        execution_lineage_digest=None,
    )

    with pytest.raises(RuntimeError, match="execution lineage"):
        _resolve_audit_material(
            CANONICAL_HIGH_RISK_ACTION_PROMPT,
            CANONICAL_HIGH_RISK_ACTION_MODEL,
            Settings(),
            evaluation,
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
            confirmation_context=invalid_context,
        )
