"""Cross-path invariants for caller-visible confirmation proof surfaces."""

from __future__ import annotations

from backend.app.core.config import Settings
from backend.app.core.types import AttestationState, EndpointTrustLevel, RiskLevel, RouteDecision
from backend.app.policy.engine import (
    AttestationReport,
    ConfirmationRuntimeEvidence,
    ConfirmationSession,
)
from backend.app.service import confirmation
from backend.app.service.chat_confirmation import resolve_confirmation
from backend.tests.support.action_cases import (
    CANONICAL_HIGH_RISK_ACTION_INTENT,
    CANONICAL_HIGH_RISK_ACTION_MODEL,
    CANONICAL_HIGH_RISK_ACTION_PROMPT,
)
from backend.tests.test_confirmation import FakeEngine


def _public_confirmation_settings() -> Settings:
    return Settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=False,
    )


def test_challenge_and_approve_share_one_top_level_runtime_truth(monkeypatch) -> None:
    settings = _public_confirmation_settings()
    report = AttestationReport(
        state=AttestationState.VERIFIED,
        measurement="cd" * 32,
        evidence_type="ed25519-local-quote",
        message="verified",
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=report,
        supports_confirmation=True,
        issued_proof="confirm-proof",
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    challenge = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    assert challenge.session_id is not None
    assert challenge.capability is not None
    assert challenge.action_digest is not None
    assert challenge.action_summary is not None
    assert challenge.display_hash is not None
    assert challenge.runtime_binding_hash is not None
    approved = confirmation.approve_confirmation(
        challenge.session_id,
        challenge.capability,
        challenge.action_digest,
        challenge.action_summary,
        challenge.display_hash,
        challenge.approval_generation,
        challenge.runtime_binding_hash,
        settings,
        intent_binding=challenge.intent_binding,
    )

    assert challenge.attestation_state == approved.attestation_state
    assert challenge.measurement == approved.measurement
    assert challenge.evidence_type == "ed25519-local-quote"
    assert challenge.evidence_type == report.evidence_type
    assert challenge.runtime_binding_hash == approved.runtime_binding_hash


def test_challenge_top_level_runtime_truth_comes_from_session_bound_evidence(
    monkeypatch,
) -> None:
    settings = _public_confirmation_settings()
    report = AttestationReport(
        state=AttestationState.VERIFIED,
        measurement="ab" * 32,
        evidence_type="stale-cache-quote",
        message="verified",
    )
    session_report = AttestationReport(
        state=AttestationState.MEASURED,
        measurement="cd" * 32,
        evidence_type="session-bound-quote",
        message="verified",
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=report,
        supports_confirmation=True,
        session=ConfirmationSession(
            session_id="session-1",
            capability="cap-1",
            target="llm.generate",
            rights=("confirm", "invoke"),
            measurement="cd" * 32,
            attestation=session_report,
            runtime_binding_hash="ef" * 32,
        ),
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    challenge = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )

    assert challenge.attestation_state == AttestationState.MEASURED
    assert challenge.measurement == "cd" * 32
    assert challenge.evidence_type == "session-bound-quote"
    assert challenge.runtime_binding_hash == "ef" * 32
    assert challenge.measurement != report.measurement
    assert challenge.evidence_type != report.evidence_type


def test_replay_top_level_runtime_truth_comes_from_bound_runtime_evidence(
    monkeypatch,
) -> None:
    settings = _public_confirmation_settings()
    stale_report = AttestationReport(
        state=AttestationState.VERIFIED,
        measurement="cd" * 32,
        evidence_type="stale-cache-quote",
        message="verified",
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=stale_report,
        supports_confirmation=True,
        supports_trusted_confirmation_material=True,
        issued_proof="confirm-proof",
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    evaluation = confirmation.evaluate_policy(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        settings,
        engine,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    challenge = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    engine.confirmation_runtime_evidence = ConfirmationRuntimeEvidence(
        attestation_state=AttestationState.MEASURED,
        runtime_binding_hash=evaluation.runtime_binding_hash or "de" * 32,
        measurement="ef" * 32,
        evidence_type="bound-runtime-quote",
    )

    resolution = resolve_confirmation(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        "req-proof-invariant",
        evaluation,
        engine,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        session_id=challenge.session_id,
        capability=challenge.capability,
        confirmation_token="confirm-proof",  # noqa: S106
    )

    assert resolution.confirmation_context is not None
    assert resolution.confirmation_context.attestation_state == AttestationState.MEASURED
    assert resolution.confirmation_context.measurement == "ef" * 32
    assert resolution.confirmation_context.evidence_type == "bound-runtime-quote"
    assert resolution.confirmation_context.measurement != stale_report.measurement
    assert resolution.confirmation_context.evidence_type != stale_report.evidence_type
    assert (
        resolution.confirmation_context.runtime_binding_hash
        == engine.confirmation_runtime_evidence.runtime_binding_hash
    )
    assert engine.last_confirmation_runtime_evidence_request == evaluation.runtime_binding_hash
