#!/usr/bin/env python3
"""Validate shared-buffer structured confirmation lineage against the live TA runtime."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.core.action_intent import ActionIntent, EgressChannel, EgressIntent  # noqa: E402
from backend.app.core.config import Settings  # noqa: E402
from backend.app.core.decision_binding import (  # noqa: E402
    DecisionBinding,
    build_decision_binding,
    build_decision_binding_digest,
)
from backend.app.core.execution_binding import (  # noqa: E402
    ExecutionInputOrigin,
    ProtectedComputeWitness,
)
from backend.app.core.types import EndpointTrustLevel, RiskSource, RouteDecision  # noqa: E402
from backend.app.policy.engine import (  # noqa: E402
    ConfirmationRuntimeEvidence,
    ConfirmationSession,
    DerivedConfirmationMaterial,
    MeasurementChain,
    SecureInferenceDecision,
    SecureInferenceStatus,
)
from backend.app.policy.tee_engine import TEEEngine  # noqa: E402
from backend.app.policy.tee_runtime.confirmation import discard_confirmation_session  # noqa: E402
from backend.app.policy.tee_runtime.evidence import get_measurement_log  # noqa: E402
from backend.app.service.confirmation_material import (  # noqa: E402
    ConfirmationMaterial,
    build_action_digest,
    build_confirmation_context,
    confirmation_material_from_context,
    confirmation_material_from_derived,
    confirmation_material_from_session,
)


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


@dataclass(frozen=True)
class _SharedBufferSessionArtifacts:
    session: ConfirmationSession
    decision_binding: DecisionBinding
    decision_binding_digest: str
    session_material: ConfirmationMaterial
    context_execution_lineage_digest: str | None
    context_material: ConfirmationMaterial


def _load_case(
    case_path: Path,
) -> tuple[str, str, ActionIntent, RouteDecision, RiskSource, EndpointTrustLevel]:
    case_payload = json.loads(case_path.read_text(encoding="utf-8"))
    action_intent_payload = case_payload.get("action_intent")
    decision_binding_payload = case_payload.get("expected_decision_binding")
    if not isinstance(action_intent_payload, dict):
        msg = "validation case is missing action_intent"
        raise RuntimeError(msg)
    if not isinstance(decision_binding_payload, dict):
        msg = "validation case is missing expected_decision_binding"
        raise RuntimeError(msg)
    egress_payload = action_intent_payload.get("egress")
    if egress_payload is None or not isinstance(egress_payload, dict):
        msg = "validation case is missing action_intent.egress"
        raise RuntimeError(msg)
    prompt = case_payload["prompt"]
    model = case_payload["model"]
    action_intent = ActionIntent(
        action_type=action_intent_payload["action_type"],
        subject=action_intent_payload["subject"],
        data_labels=tuple(action_intent_payload.get("data_labels", ())),
        egress=EgressIntent(
            channel=EgressChannel(egress_payload["channel"]),
            purpose=egress_payload["purpose"],
            destination=egress_payload.get("destination"),
        ),
    )
    route = RouteDecision(decision_binding_payload["route"])
    risk_source = RiskSource(decision_binding_payload["risk_source"])
    trust_level = EndpointTrustLevel(decision_binding_payload["trust_level"])
    return prompt, model, action_intent, route, risk_source, trust_level


def _build_settings(
    args: argparse.Namespace,
    trust_level: EndpointTrustLevel,
) -> Settings:
    return Settings(
        policy_engine="tee",
        endpoint_trust_level=trust_level,
        require_trusted_confirmation=True,
        enable_secure_inference_classifier=True,
        ta_socket_path=args.socket_path,
        ta_socket_timeout_seconds=args.timeout_seconds,
    )


def _require_ready_runtime(engine: TEEEngine) -> SecureInferenceStatus:
    runtime_status = engine.get_secure_inference_status()
    _expect(
        runtime_status.ready,
        runtime_status.message or "secure inference runtime is not ready",
    )
    _expect(
        runtime_status.binding_hash is not None,
        "secure runtime binding hash is missing",
    )
    _expect(
        runtime_status.feature_dim is not None,
        "secure inference runtime did not report feature_dim",
    )
    return runtime_status


def _run_shared_buffer_decision(
    engine: TEEEngine,
    feature_vector: tuple[float, ...],
    threshold: float,
    *,
    label: str,
) -> SecureInferenceDecision:
    decision = engine.infer_risk_from_features(
        feature_vector,
        threshold,
        include_execution_proof=True,
    )
    _expect(
        decision.execution_input_origin == ExecutionInputOrigin.SHARED_BUFFER,
        f"{label} validation did not return shared_buffer execution input origin",
    )
    _expect(
        decision.execution_binding_digest is not None,
        f"{label} validation is missing execution_binding_digest",
    )
    _expect(
        decision.execution_input_hash is not None,
        f"{label} validation is missing execution_input_hash",
    )
    _expect(
        decision.execution_proof is not None,
        f"{label} validation is missing execution_proof",
    )
    return decision


def _live_runtime_binding_hash(
    runtime_status: SecureInferenceStatus,
    *,
    label: str,
) -> str:
    binding_hash = runtime_status.binding_hash
    _expect(
        binding_hash is not None,
        f"{label} validation did not return a live confirmation runtime binding hash",
    )
    return binding_hash


def _open_shared_buffer_confirmation_session(
    engine: TEEEngine,
    settings: Settings,
    *,
    prompt: str,
    model: str,
    action_intent: ActionIntent,
    route: RouteDecision,
    risk_source: RiskSource,
    trust_level: EndpointTrustLevel,
    decision: SecureInferenceDecision,
    confirmation_runtime_status: SecureInferenceStatus,
) -> _SharedBufferSessionArtifacts:
    runtime_binding_hash = _live_runtime_binding_hash(
        confirmation_runtime_status,
        label="shared-buffer",
    )
    decision_binding = build_decision_binding(
        prompt,
        model,
        settings.confirmation_target,
        route,
        risk_source,
        trust_level,
    )
    decision_binding_digest = build_decision_binding_digest(decision_binding)
    session = engine.open_confirmation_session(
        "validation-shared-buffer-lineage",
        settings.confirmation_target,
        ("confirm", "invoke"),
        decision_binding=decision_binding,
        decision_binding_digest=decision_binding_digest,
        action_intent=action_intent,
        runtime_binding_hash=runtime_binding_hash,
        execution_binding_digest=decision.execution_binding_digest,
        execution_input_hash=decision.execution_input_hash,
        execution_proof=decision.execution_proof,
    )
    _expect(
        session.runtime_binding_hash is not None,
        "shared-buffer confirmation session is missing runtime_binding_hash",
    )
    _expect(
        session.execution_binding is not None,
        "shared-buffer confirmation session is missing execution_binding",
    )
    _expect(
        session.execution_binding_digest is not None,
        "shared-buffer confirmation session is missing execution_binding_digest",
    )
    _expect(
        session.execution_binding.input_origin == ExecutionInputOrigin.SHARED_BUFFER,
        "shared-buffer confirmation session did not bind shared_buffer execution input origin",
    )
    _expect(
        session.execution_lineage_digest is not None,
        "shared-buffer confirmation session is missing execution_lineage_digest",
    )

    session_material = confirmation_material_from_session(
        session,
        target=settings.confirmation_target,
    )
    runtime_evidence = ConfirmationRuntimeEvidence(
        attestation_state=session.attestation.state,
        runtime_binding_hash=session.runtime_binding_hash,
        measurement=session.measurement or session.attestation.measurement,
        evidence_type=session.attestation.evidence_type,
    )
    context = build_confirmation_context(
        session.session_id,
        session.capability,
        session_material,
        runtime_evidence=runtime_evidence,
        approval_generation=confirmation_runtime_status.generation,
    )
    return _SharedBufferSessionArtifacts(
        session=session,
        decision_binding=decision_binding,
        decision_binding_digest=decision_binding_digest,
        session_material=session_material,
        context_execution_lineage_digest=context.execution_lineage_digest,
        context_material=confirmation_material_from_context(context),
    )


def _derive_shared_buffer_confirmation_material(
    engine: TEEEngine,
    settings: Settings,
    *,
    action_intent: ActionIntent,
    feature_vector: tuple[float, ...],
    threshold: float,
    decision_binding: DecisionBinding,
    decision_binding_digest: str,
) -> tuple[DerivedConfirmationMaterial, SecureInferenceStatus]:
    derive_decision = _run_shared_buffer_decision(
        engine,
        feature_vector,
        threshold,
        label="derive",
    )
    derive_runtime_status = engine.get_secure_inference_status()
    derived_material_payload = engine.derive_confirmation_material(
        settings.confirmation_target,
        _live_runtime_binding_hash(derive_runtime_status, label="derive"),
        decision_binding=decision_binding,
        decision_binding_digest=decision_binding_digest,
        action_intent=action_intent,
        execution_binding_digest=derive_decision.execution_binding_digest,
        execution_input_hash=derive_decision.execution_input_hash,
        execution_proof=derive_decision.execution_proof,
    )
    derived_material = confirmation_material_from_derived(
        settings.confirmation_target,
        derived_material_payload.action_digest,
        derived_material_payload.action_summary,
        derived_material_payload.display_hash,
        derived_material_payload.decision_binding,
        derived_material_payload.decision_binding_digest,
        derived_material_payload.intent_binding,
        runtime_binding_hash=_live_runtime_binding_hash(derive_runtime_status, label="derive"),
        execution_binding=derived_material_payload.execution_binding,
        execution_binding_digest=derived_material_payload.execution_binding_digest,
        execution_lineage_digest=derived_material_payload.execution_lineage_digest,
        intent_adjudication=derived_material_payload.intent_adjudication,
        intent_adjudication_digest=derived_material_payload.intent_adjudication_digest,
    )
    return derived_material, derive_runtime_status


def _assert_shared_buffer_lineage_materials(
    session_artifacts: _SharedBufferSessionArtifacts,
    derived_material: DerivedConfirmationMaterial,
    derive_runtime_status: SecureInferenceStatus,
) -> None:
    session = session_artifacts.session
    _expect(
        session_artifacts.session_material.execution_lineage_digest
        == session.execution_lineage_digest,
        "session material did not preserve shared-buffer execution_lineage_digest",
    )
    _expect(
        session_artifacts.context_execution_lineage_digest == session.execution_lineage_digest,
        "confirmation context did not preserve shared-buffer execution_lineage_digest",
    )
    _expect(
        session_artifacts.context_material.execution_lineage_digest
        == session.execution_lineage_digest,
        "context reconstruction did not preserve shared-buffer execution_lineage_digest",
    )
    _expect(
        derived_material.execution_binding is not None
        and derived_material.execution_binding.input_origin == ExecutionInputOrigin.SHARED_BUFFER,
        "TA-derived confirmation material did not preserve shared_buffer execution binding",
    )
    _expect(
        derived_material.execution_lineage_digest is not None,
        "TA-derived confirmation material is missing execution_lineage_digest",
    )
    _expect(
        derived_material.execution_binding_digest is not None,
        "TA-derived confirmation material is missing execution_binding_digest",
    )
    digest_without_lineage = build_action_digest(
        derived_material.decision_binding,
        display_hash=derived_material.display_hash,
        runtime_binding_hash=_live_runtime_binding_hash(derive_runtime_status, label="derive"),
        protected_compute_witness=ProtectedComputeWitness.from_execution_binding(
            derived_material.execution_binding
        ),
        intent_binding=derived_material.intent_binding,
        decision_binding_digest=derived_material.decision_binding_digest,
        execution_binding_digest=derived_material.execution_binding_digest,
        intent_adjudication_digest=derived_material.intent_adjudication_digest,
    )
    _expect(
        digest_without_lineage != derived_material.action_digest,
        "shared-buffer action_digest does not change when execution_lineage_digest is removed",
    )


def _assert_shared_buffer_confirmation_chain(
    engine: TEEEngine,
    settings: Settings,
    *,
    prompt: str,
    model: str,
    action_intent: ActionIntent,
    route: RouteDecision,
    risk_source: RiskSource,
    trust_level: EndpointTrustLevel,
    decision: SecureInferenceDecision,
    confirmation_runtime_status: SecureInferenceStatus,
    feature_vector: tuple[float, ...],
    threshold: float,
) -> tuple[ConfirmationSession, DerivedConfirmationMaterial]:
    session_artifacts = _open_shared_buffer_confirmation_session(
        engine,
        settings,
        prompt=prompt,
        model=model,
        action_intent=action_intent,
        route=route,
        risk_source=risk_source,
        trust_level=trust_level,
        decision=decision,
        confirmation_runtime_status=confirmation_runtime_status,
    )
    derived_material, derive_runtime_status = _derive_shared_buffer_confirmation_material(
        engine,
        settings,
        action_intent=action_intent,
        feature_vector=feature_vector,
        threshold=threshold,
        decision_binding=session_artifacts.decision_binding,
        decision_binding_digest=session_artifacts.decision_binding_digest,
    )
    _assert_shared_buffer_lineage_materials(
        session_artifacts,
        derived_material,
        derive_runtime_status,
    )
    return session_artifacts.session, derived_material


def _assert_shared_buffer_measurement_events(
    measurement_before: MeasurementChain,
    measurement_after: MeasurementChain,
) -> None:
    new_events = measurement_after.events[len(measurement_before.events) :]
    _expect(
        len(new_events) == 10,
        (
            "shared-buffer flow did not produce exactly two "
            "register/bind/consume/zeroize/release lifecycles"
        ),
    )
    expected_event_names = [
        "buffer_register",
        "buffer_bind",
        "buffer_consume",
        "buffer_zeroize",
        "buffer_release",
    ]
    _expect(
        [event.event_name for event in new_events] == expected_event_names + expected_event_names,
        "shared-buffer flow appended unexpected global measurement events",
    )
    _expect(
        all(
            event.execution_input_origin == ExecutionInputOrigin.SHARED_BUFFER
            for event in new_events
        ),
        "shared-buffer lifecycle events lost shared_buffer execution origin",
    )
    _expect(
        measurement_after.pcr != measurement_before.pcr,
        "shared-buffer lifecycle did not advance the global measurement chain",
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--case-file",
        default="sample_data/action_cases/canonical_high_risk_action_approval.json",
    )
    parser.add_argument("--socket-path", default="/tmp/tagw_ta.sock")  # noqa: S108
    parser.add_argument("--timeout-seconds", type=float, default=5.0)
    parser.add_argument("--threshold", type=float, default=0.65)
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()

    prompt, model, action_intent, route, risk_source, trust_level = _load_case(Path(args.case_file))
    settings = _build_settings(args, trust_level)
    engine: TEEEngine | None = None
    session: ConfirmationSession | None = None
    try:
        engine = TEEEngine(settings)
        runtime_status = _require_ready_runtime(engine)
        measurement_before = get_measurement_log(engine._require_client())
        feature_vector = tuple((index + 1) / 10.0 for index in range(runtime_status.feature_dim))
        decision = _run_shared_buffer_decision(
            engine,
            feature_vector,
            args.threshold,
            label="shared-buffer",
        )
        confirmation_runtime_status = engine.get_secure_inference_status()
        session, derived_material = _assert_shared_buffer_confirmation_chain(
            engine,
            settings,
            prompt=prompt,
            model=model,
            action_intent=action_intent,
            route=route,
            risk_source=risk_source,
            trust_level=trust_level,
            decision=decision,
            confirmation_runtime_status=confirmation_runtime_status,
            feature_vector=feature_vector,
            threshold=args.threshold,
        )
        measurement_after = get_measurement_log(engine._require_client())
        _assert_shared_buffer_measurement_events(measurement_before, measurement_after)
        assert session.execution_binding is not None
        if not args.quiet:
            sys.stdout.write("shared-buffer execution lineage: PASS\n")
            sys.stdout.write(f"  session_id={session.session_id}\n")
            sys.stdout.write(f"  input_origin={session.execution_binding.input_origin.value}\n")
            sys.stdout.write(
                f"  session_execution_binding_digest={session.execution_binding_digest}\n"
            )
            sys.stdout.write(
                f"  session_execution_lineage_digest={session.execution_lineage_digest}\n"
            )
            sys.stdout.write(
                f"  derived_execution_binding_digest={derived_material.execution_binding_digest}\n"
            )
            sys.stdout.write(
                f"  derived_execution_lineage_digest={derived_material.execution_lineage_digest}\n"
            )
        return 0
    finally:
        if session is not None and engine is not None:
            discard_confirmation_session(
                engine._require_client(),
                session.session_id,
                session.capability,
            )
        if engine is not None:
            engine.close()


if __name__ == "__main__":
    raise SystemExit(main())
