"""Split tests from legacy test_tee_engine module: test_status_truth.py."""

from __future__ import annotations

import pytest

from backend.app.core.config import Settings
from backend.app.core.decision_binding import build_decision_binding_digest
from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    ExecutionMode,
    build_execution_binding_digest,
)
from backend.app.core.types import AttestationState, RiskLevel
from backend.app.policy.engine import MeasurementChain
from backend.app.policy.tee_engine import TEEEngine
from backend.app.policy.tee_runtime import protocol
from backend.app.service.action_intent import build_trusted_intent_material
from backend.tests.support.action_cases import (
    CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
    CANONICAL_HIGH_RISK_ACTION_INTENT,
    CANONICAL_HIGH_RISK_ACTION_SUMMARY,
)
from backend.tests.support.tee_engine import (
    FakeClient,
    _build_attest_response,
    _build_component_status_response,
    _build_infer_status_response,
    _build_measurement_log_response,
    _patch_runtime_client,
    _write_attestation_public_key,
)


def test_tee_engine_initializes_and_parses_runtime_state(monkeypatch, tmp_path) -> None:
    nonce = bytes.fromhex("22" * 32)
    measurement = bytes.fromhex("33" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [_build_attest_response(nonce, measurement)],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=measurement,
                    generation=2,
                    storage_state=1,
                    persisted_generation=2,
                    witness_generation=2,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=measurement,
                    generation=2,
                    storage_state=1,
                    persisted_generation=2,
                    witness_generation=2,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
            ],
        },
        json_responses={},
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    settings = Settings(
        policy_engine="tee",
        ta_attestation_public_key_path=str(key_path),
        ta_require_attestation_verification=True,
    )

    engine = TEEEngine(settings)
    status = engine.get_secure_inference_status()

    assert engine.measurement == measurement.hex()
    assert engine.get_attestation_report().state == AttestationState.VERIFIED
    assert engine.get_attestation_report().attested_runtime is not None
    assert status.ready is True
    assert status.feature_dim == 4
    assert status.encoder_measurement == "44" * 32
    assert status.head_measurement == measurement.hex()
    assert status.generation == 2
    assert status.binding_hash == "de" * 32
    assert status.encoder_load_epoch == 3
    assert status.head_load_epoch == 4
    assert status.storage_state == "ready"
    assert status.storage_reason == "none"
    assert status.persisted_generation == 2
    assert status.witness_generation == 2
    assert status.attested is not None
    assert status.attested.binding_hash == "de" * 32
    assert status.attested_consistent is True
    assert status.attested_consistency_reason is None
    engine.close()
    assert fake_client.closed is True


def test_tee_engine_policy_confirmation_and_evidence(monkeypatch, tmp_path) -> None:
    nonce = bytes.fromhex("55" * 32)
    measurement = bytes.fromhex("66" * 32)
    execution_input_hash = "11" * 32
    execution_proof = "22" * 32
    execution_binding = ExecutionBinding(
        mode=ExecutionMode.SHARED_BUFFER_INFERENCE,
        runtime_generation=2,
        runtime_binding_hash="de" * 32,
        encoder_measurement="44" * 32,
        head_measurement=measurement.hex(),
        encoder_load_epoch=3,
        head_load_epoch=4,
        buffer_epoch=6,
    )
    execution_binding_digest = build_execution_binding_digest(execution_binding)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [_build_attest_response(nonce, measurement, generation=0)],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=False,
                    feature_dim=0,
                    hidden_dim=0,
                    output_dim=0,
                    encoder_measurement=bytes(32),
                    head_measurement=bytes(32),
                    storage_state=0,
                    storage_reason="none",
                )
            ],
            protocol.CMD_CLASSIFY: [bytes([protocol.STATUS_OK, 1, 1, 1, 0, 4]) + b"pii!"],
            protocol.CMD_REDACT: [bytes([protocol.STATUS_OK, 0, 1, 1, 5]) + b"email[EMAIL]"],
            protocol.CMD_AUDIT_SIGN: [bytes([protocol.STATUS_OK]) + bytes.fromhex("77" * 32)],
            protocol.CMD_MEASUREMENT_LOG: [_build_measurement_log_response()],
            protocol.CMD_COMPONENT_STATUS: [_build_component_status_response()],
        },
        json_responses={
            protocol.CMD_OPEN_SESSION: [
                {
                    "session_id": "sid-1",
                    "capability": "cap-1",
                    "expires_at": 1711111411,
                    "measurement": measurement.hex(),
                    "runtime_binding_hash": "de" * 32,
                    "execution_binding": {
                        "mode": execution_binding.mode.value,
                        "input_origin": execution_binding.input_origin.value,
                        "protected_components": ["risk_head"],
                        "runtime_generation": 2,
                        "runtime_binding_hash": "de" * 32,
                        "encoder_measurement": "44" * 32,
                        "head_measurement": measurement.hex(),
                        "encoder_load_epoch": 3,
                        "head_load_epoch": 4,
                        "buffer_epoch": 6,
                    },
                    "execution_binding_digest": execution_binding_digest,
                }
            ],
            protocol.CMD_ISSUE_CONFIRM: [
                {
                    "token": "proof-1",
                    "execution_binding": {
                        "mode": execution_binding.mode.value,
                        "input_origin": execution_binding.input_origin.value,
                        "protected_components": ["risk_head"],
                        "runtime_generation": 2,
                        "runtime_binding_hash": "de" * 32,
                        "encoder_measurement": "44" * 32,
                        "head_measurement": measurement.hex(),
                        "encoder_load_epoch": 3,
                        "head_load_epoch": 4,
                        "buffer_epoch": 6,
                    },
                    "execution_binding_digest": execution_binding_digest,
                }
            ],
            protocol.CMD_VERIFY_CONFIRM: [{"valid": True}],
        },
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    settings = Settings(
        policy_engine="tee",
        ta_attestation_public_key_path=str(key_path),
        ta_require_attestation_verification=True,
    )
    engine = TEEEngine(settings)

    classification = engine.classify("contact me")
    redaction = engine.redact("contact me")
    session = engine.open_confirmation_session(
        "req-1",
        "llm.generate",
        ("confirm", "invoke"),
        execution_binding_digest=execution_binding_digest,
        execution_input_hash=execution_input_hash,
        execution_proof=execution_proof,
    )
    issued_confirmation = engine.issue_confirmation_token(
        "sid-1",
        "cap-1",
        "digest-1",
        "summary-1",
        "11" * 32,
        "de" * 32,
    )
    measurement_log = engine.get_measurement_log()
    components = engine.get_component_status()

    assert classification.risk_level == RiskLevel.SENSITIVE
    assert classification.reasons == ["pii!"]
    assert redaction.redaction_count == 1
    assert engine.sign_audit('{"ok":true}') == "77" * 32
    assert session.session_id == "sid-1"
    assert session.execution_binding == execution_binding
    assert session.execution_binding.protected_components == ("risk_head",)
    assert session.execution_binding_digest == execution_binding_digest
    assert issued_confirmation.token == "proof-1"  # noqa: S105
    assert issued_confirmation.execution_binding == execution_binding
    assert issued_confirmation.execution_binding.protected_components == ("risk_head",)
    assert issued_confirmation.execution_binding_digest == execution_binding_digest
    assert (
        engine.verify_confirmation_token(
            "sid-1",
            "cap-1",
            "digest-1",
            "summary-1",
            "11" * 32,
            "de" * 32,
            "proof-1",
        )
        is True
    )
    assert isinstance(measurement_log, MeasurementChain)
    assert measurement_log.events[0].label == "runtime"
    assert measurement_log.events[0].event_name == "runtime_binary"
    assert measurement_log.events[0].runtime_generation == 0
    assert measurement_log.events[0].execution_input_origin == ExecutionInputOrigin.NONE
    assert measurement_log.events[1].event_name == "risk_encoder_load"
    assert measurement_log.events[1].runtime_generation == 7
    assert measurement_log.events[1].component_load_epoch == 3
    assert measurement_log.events[1].execution_input_origin == ExecutionInputOrigin.NONE
    assert components[0].name == "risk_head"
    assert components[0].state == "ready"
    assert fake_client.json_calls[0][0] == protocol.CMD_OPEN_SESSION
    assert fake_client.json_calls[0][1]["execution_binding_digest"] == execution_binding_digest
    assert fake_client.json_calls[0][1]["execution_input_hash"] == execution_input_hash
    assert fake_client.json_calls[0][1]["execution_proof"] == execution_proof


def test_tee_engine_structured_confirmation_material_is_ta_derived(monkeypatch, tmp_path) -> None:
    nonce = bytes.fromhex("56" * 32)
    measurement = bytes.fromhex("67" * 32)
    execution_input_hash = "11" * 32
    execution_proof = "22" * 32
    execution_lineage_digest = "78" * 32
    execution_binding = ExecutionBinding(
        mode=ExecutionMode.SHARED_BUFFER_INFERENCE,
        runtime_generation=2,
        runtime_binding_hash="de" * 32,
        encoder_measurement="44" * 32,
        head_measurement=measurement.hex(),
        encoder_load_epoch=3,
        head_load_epoch=4,
        buffer_epoch=6,
    )
    execution_binding_digest = build_execution_binding_digest(execution_binding)
    trusted_intent_material = build_trusted_intent_material(CANONICAL_HIGH_RISK_ACTION_INTENT)
    decision_binding_digest = build_decision_binding_digest(
        CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING
    )
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    material_response = {
        "action_digest": "ab" * 32,
        "action_summary": CANONICAL_HIGH_RISK_ACTION_SUMMARY,
        "display_hash": "cd" * 32,
        "decision_binding": {
            "prompt_sha256": CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING.prompt_sha256,
            "model": CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING.model,
            "target": CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING.target,
            "route": CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING.route.value,
            "risk_source": CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING.risk_source.value,
            "trust_level": CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING.trust_level.value,
        },
        "decision_binding_digest": decision_binding_digest,
        "intent_binding": {
            "source": "provided",
            "action_intent_summary": CANONICAL_HIGH_RISK_ACTION_SUMMARY,
            "action_intent_digest": trusted_intent_material.intent_binding.action_intent_digest,
            "egress_intent_digest": trusted_intent_material.intent_binding.egress_intent_digest,
        },
        "action_intent_digest": trusted_intent_material.intent_binding.action_intent_digest,
        "egress_intent_digest": trusted_intent_material.intent_binding.egress_intent_digest,
        "intent_adjudication": {
            "action_type": "prepare_external_approval_summary",
            "subject": "incident review share package",
            "egress_channel": "public_cloud_model",
            "data_sensitivity": "declared",
            "data_label_count": 3,
            "reason_codes": ["non_local_egress", "declared_data_labels"],
            "consistency_verdict": "indeterminate",
            "intent_risk": "sensitive",
        },
        "intent_adjudication_digest": trusted_intent_material.intent_adjudication_digest,
        "execution_binding": {
            "mode": execution_binding.mode.value,
            "input_origin": execution_binding.input_origin.value,
            "protected_components": ["risk_head"],
            "runtime_generation": 2,
            "runtime_binding_hash": "de" * 32,
            "encoder_measurement": "44" * 32,
            "head_measurement": measurement.hex(),
            "encoder_load_epoch": 3,
            "head_load_epoch": 4,
            "buffer_epoch": 6,
        },
        "execution_binding_digest": execution_binding_digest,
        "execution_lineage_digest": execution_lineage_digest,
    }
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [_build_attest_response(nonce, measurement, generation=0)],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=False,
                    feature_dim=0,
                    hidden_dim=0,
                    output_dim=0,
                    encoder_measurement=bytes(32),
                    head_measurement=bytes(32),
                    storage_state=0,
                    storage_reason="none",
                )
            ],
        },
        json_responses={
            protocol.CMD_OPEN_SESSION: [
                {
                    "session_id": "sid-structured",
                    "capability": "cap-structured",
                    "expires_at": 1711111411,
                    "measurement": measurement.hex(),
                    "runtime_binding_hash": "de" * 32,
                    **material_response,
                }
            ],
            protocol.CMD_DERIVE_CONFIRMATION_MATERIAL: [material_response],
        },
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    settings = Settings(
        policy_engine="tee",
        ta_attestation_public_key_path=str(key_path),
        ta_require_attestation_verification=True,
    )
    engine = TEEEngine(settings)

    session = engine.open_confirmation_session(
        "req-structured",
        "llm.generate",
        ("confirm", "invoke"),
        decision_binding=CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
        decision_binding_digest=decision_binding_digest,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        runtime_binding_hash="de" * 32,
        execution_binding_digest=execution_binding_digest,
        execution_input_hash=execution_input_hash,
        execution_proof=execution_proof,
    )
    material = engine.derive_confirmation_material(
        "llm.generate",
        "de" * 32,
        decision_binding=CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
        decision_binding_digest=decision_binding_digest,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        execution_binding_digest=execution_binding_digest,
        execution_input_hash=execution_input_hash,
        execution_proof=execution_proof,
    )

    assert session.action_digest == "ab" * 32
    assert session.action_summary == CANONICAL_HIGH_RISK_ACTION_SUMMARY
    assert session.display_hash == "cd" * 32
    assert session.runtime_binding_hash == "de" * 32
    assert session.decision_binding == CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING
    assert session.decision_binding_digest == decision_binding_digest
    assert session.intent_binding is not None
    assert session.intent_binding.action_intent_summary == CANONICAL_HIGH_RISK_ACTION_SUMMARY
    assert session.execution_binding == execution_binding
    assert session.execution_binding.protected_components == ("risk_head",)
    assert session.execution_binding_digest == execution_binding_digest
    assert session.execution_lineage_digest == execution_lineage_digest
    assert material.action_digest == "ab" * 32
    assert material.action_summary == CANONICAL_HIGH_RISK_ACTION_SUMMARY
    assert material.decision_binding == CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING
    assert material.decision_binding_digest == decision_binding_digest
    assert material.execution_binding == execution_binding
    assert material.execution_lineage_digest == execution_lineage_digest
    assert fake_client.json_calls[0][0] == protocol.CMD_OPEN_SESSION
    assert "action_digest" not in fake_client.json_calls[0][1]
    assert "action_summary" not in fake_client.json_calls[0][1]
    assert "display_hash" not in fake_client.json_calls[0][1]
    assert fake_client.json_calls[0][1]["decision_binding"] == {
        "prompt_sha256": CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING.prompt_sha256,
        "model": CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING.model,
        "target": CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING.target,
        "route": CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING.route.value,
        "risk_source": CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING.risk_source.value,
        "trust_level": CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING.trust_level.value,
    }
    assert fake_client.json_calls[0][1]["decision_binding_digest"] == decision_binding_digest
    assert fake_client.json_calls[0][1]["action_intent"]["action_type"] == (
        CANONICAL_HIGH_RISK_ACTION_INTENT.action_type
    )


def test_tee_engine_rejects_inconsistent_issued_intent_adjudication_digest(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("55" * 32)
    measurement = bytes.fromhex("66" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [_build_attest_response(nonce, measurement, generation=0)],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=False,
                    feature_dim=0,
                    hidden_dim=0,
                    output_dim=0,
                    encoder_measurement=bytes(32),
                    head_measurement=bytes(32),
                    storage_state=0,
                    storage_reason="none",
                )
            ],
        },
        json_responses={
            protocol.CMD_ISSUE_CONFIRM: [
                {
                    "token": "proof-1",
                    "intent_adjudication": {
                        "action_type": "prepare_external_approval_summary",
                        "subject": "incident review share package",
                        "egress_channel": "public_cloud_model",
                        "data_sensitivity": "declared",
                        "data_label_count": 3,
                        "reason_codes": ["non_local_egress", "declared_data_labels"],
                        "consistency_verdict": "indeterminate",
                        "intent_risk": "sensitive",
                    },
                    "intent_adjudication_digest": "00" * 32,
                }
            ],
        },
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    settings = Settings(
        policy_engine="tee",
        ta_attestation_public_key_path=str(key_path),
        ta_require_attestation_verification=True,
    )
    engine = TEEEngine(settings)

    with pytest.raises(RuntimeError, match="intent_adjudication_digest does not match"):
        engine.issue_confirmation_token(
            "sid-1",
            "cap-1",
            "digest-1",
            "summary-1",
            "11" * 32,
            "de" * 32,
        )


def test_tee_engine_refreshes_attestation_after_opening_session_with_new_runtime_state(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("23" * 32)
    old_measurement = bytes.fromhex("34" * 32)
    new_measurement = bytes.fromhex("45" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [
                _build_attest_response(
                    nonce,
                    old_measurement,
                    generation=2,
                    binding_hash="de" * 32,
                ),
                _build_attest_response(
                    nonce,
                    new_measurement,
                    generation=3,
                    binding_hash="ef" * 32,
                ),
            ],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=old_measurement,
                    generation=2,
                    binding_hash=bytes.fromhex("de" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=new_measurement,
                    generation=3,
                    binding_hash=bytes.fromhex("ef" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=new_measurement,
                    generation=3,
                    binding_hash=bytes.fromhex("ef" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
            ],
        },
        json_responses={
            protocol.CMD_OPEN_SESSION: [
                {
                    "session_id": "sid-refresh",
                    "capability": "cap-refresh",
                    "expires_at": 1711111411,
                    "measurement": new_measurement.hex(),
                    "runtime_binding_hash": "ef" * 32,
                }
            ]
        },
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    engine = TEEEngine(
        Settings(
            policy_engine="tee",
            ta_attestation_public_key_path=str(key_path),
            ta_require_attestation_verification=True,
        )
    )

    session = engine.open_confirmation_session(
        "req-refresh",
        "llm.generate",
        ("confirm", "invoke"),
    )

    assert session.measurement == new_measurement.hex()
    assert session.runtime_binding_hash == "ef" * 32
    assert session.attestation.measurement == new_measurement.hex()
    assert session.attestation.attested_runtime is not None
    assert session.attestation.attested_runtime.binding_hash == "ef" * 32
    assert engine.measurement == new_measurement.hex()
    assert engine.get_attestation_report().measurement == new_measurement.hex()
    assert engine.get_attestation_report().attested_runtime is not None
    assert engine.get_attestation_report().attested_runtime.binding_hash == "ef" * 32
    assert engine.get_secure_inference_status().binding_hash == "ef" * 32


def test_tee_engine_returns_confirmation_runtime_evidence_for_current_runtime(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("31" * 32)
    measurement = bytes.fromhex("41" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [
                _build_attest_response(nonce, measurement, generation=2),
                _build_attest_response(nonce, measurement, generation=2),
            ],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=measurement,
                    generation=2,
                    persisted_generation=2,
                    witness_generation=2,
                    binding_hash=bytes.fromhex("de" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=measurement,
                    generation=2,
                    persisted_generation=2,
                    witness_generation=2,
                    binding_hash=bytes.fromhex("de" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
            ],
        },
        json_responses={},
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    engine = TEEEngine(
        Settings(
            policy_engine="tee",
            ta_attestation_public_key_path=str(key_path),
            ta_require_attestation_verification=True,
        )
    )

    evidence = engine.get_confirmation_runtime_evidence("de" * 32)

    assert evidence.attestation_state == AttestationState.VERIFIED
    assert evidence.runtime_binding_hash == "de" * 32
    assert evidence.measurement == measurement.hex()
    assert evidence.evidence_type == "ed25519-local-quote"
    assert len(fake_client.send_calls) == 4


def test_tee_engine_rejects_confirmation_runtime_evidence_when_live_runtime_drifted_after_verify(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("34" * 32)
    old_measurement = bytes.fromhex("44" * 32)
    new_measurement = bytes.fromhex("54" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [
                _build_attest_response(
                    nonce,
                    old_measurement,
                    generation=2,
                    binding_hash="de" * 32,
                ),
                _build_attest_response(
                    nonce,
                    new_measurement,
                    generation=3,
                    binding_hash="ef" * 32,
                ),
            ],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("55" * 32),
                    head_measurement=old_measurement,
                    generation=2,
                    persisted_generation=2,
                    witness_generation=2,
                    binding_hash=bytes.fromhex("de" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("66" * 32),
                    head_measurement=new_measurement,
                    generation=3,
                    persisted_generation=3,
                    witness_generation=3,
                    binding_hash=bytes.fromhex("ef" * 32),
                    encoder_load_epoch=5,
                    head_load_epoch=6,
                ),
            ],
        },
        json_responses={},
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    engine = TEEEngine(
        Settings(
            policy_engine="tee",
            ta_attestation_public_key_path=str(key_path),
            ta_require_attestation_verification=True,
        )
    )

    with pytest.raises(
        RuntimeError,
        match="Post-verify attestation binding hash does not match confirmation runtime",
    ):
        engine.get_confirmation_runtime_evidence("de" * 32)

    assert len(fake_client.send_calls) == 4


def test_tee_engine_refreshes_confirmation_runtime_evidence_when_runtime_hash_changes(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("32" * 32)
    old_measurement = bytes.fromhex("42" * 32)
    new_measurement = bytes.fromhex("52" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [
                _build_attest_response(
                    nonce,
                    old_measurement,
                    generation=2,
                    binding_hash="de" * 32,
                ),
                _build_attest_response(
                    nonce,
                    new_measurement,
                    generation=3,
                    binding_hash="ef" * 32,
                ),
            ],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=old_measurement,
                    generation=2,
                    persisted_generation=2,
                    witness_generation=2,
                    binding_hash=bytes.fromhex("de" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=new_measurement,
                    generation=3,
                    persisted_generation=3,
                    witness_generation=3,
                    binding_hash=bytes.fromhex("ef" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
            ],
        },
        json_responses={},
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    engine = TEEEngine(
        Settings(
            policy_engine="tee",
            ta_attestation_public_key_path=str(key_path),
            ta_require_attestation_verification=True,
        )
    )

    evidence = engine.get_confirmation_runtime_evidence("ef" * 32)

    assert evidence.attestation_state == AttestationState.VERIFIED
    assert evidence.runtime_binding_hash == "ef" * 32
    assert evidence.measurement == new_measurement.hex()
    assert engine.measurement == new_measurement.hex()
    assert engine.get_attestation_report().attested_runtime is not None
    assert engine.get_attestation_report().attested_runtime.binding_hash == "ef" * 32
    assert len(fake_client.send_calls) == 4


def test_tee_engine_rejects_confirmation_runtime_evidence_when_refresh_stays_stale(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("33" * 32)
    old_measurement = bytes.fromhex("43" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [
                _build_attest_response(
                    nonce,
                    old_measurement,
                    generation=2,
                    binding_hash="de" * 32,
                ),
                _build_attest_response(
                    nonce,
                    old_measurement,
                    generation=2,
                    binding_hash="de" * 32,
                ),
            ],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=old_measurement,
                    generation=2,
                    persisted_generation=2,
                    witness_generation=2,
                    binding_hash=bytes.fromhex("de" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=old_measurement,
                    generation=2,
                    persisted_generation=2,
                    witness_generation=2,
                    binding_hash=bytes.fromhex("de" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
            ],
        },
        json_responses={},
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    engine = TEEEngine(
        Settings(
            policy_engine="tee",
            ta_attestation_public_key_path=str(key_path),
            ta_require_attestation_verification=True,
        )
    )

    with pytest.raises(
        RuntimeError,
        match="Post-verify attestation binding hash does not match confirmation runtime",
    ):
        engine.get_confirmation_runtime_evidence("ef" * 32)

    assert len(fake_client.send_calls) == 4


def test_tee_engine_rejects_session_when_post_open_attestation_stays_on_old_runtime_state(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("24" * 32)
    old_measurement = bytes.fromhex("35" * 32)
    new_measurement = bytes.fromhex("46" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [
                _build_attest_response(
                    nonce,
                    old_measurement,
                    generation=2,
                    binding_hash="de" * 32,
                ),
                _build_attest_response(
                    nonce,
                    old_measurement,
                    generation=2,
                    binding_hash="de" * 32,
                ),
            ],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=old_measurement,
                    generation=2,
                    binding_hash=bytes.fromhex("de" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=old_measurement,
                    generation=2,
                    binding_hash=bytes.fromhex("de" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
            ],
        },
        json_responses={
            protocol.CMD_OPEN_SESSION: [
                {
                    "session_id": "sid-stale",
                    "capability": "cap-stale",
                    "expires_at": 1711111411,
                    "measurement": new_measurement.hex(),
                    "runtime_binding_hash": "ef" * 32,
                }
            ],
            protocol.CMD_DISCARD_SESSION: [{}],
        },
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    engine = TEEEngine(
        Settings(
            policy_engine="tee",
            ta_attestation_public_key_path=str(key_path),
            ta_require_attestation_verification=True,
        )
    )

    with pytest.raises(
        RuntimeError,
        match="Post-open-session attestation measurement does not match session evidence",
    ):
        engine.open_confirmation_session(
            "req-stale",
            "llm.generate",
            ("confirm", "invoke"),
        )
    assert fake_client.json_calls[1][0] == protocol.CMD_DISCARD_SESSION
    assert fake_client.json_calls[1][1] == {
        "session_id": "sid-stale",
        "capability": "cap-stale",
    }


def test_tee_engine_parses_degraded_runtime_storage_reason(monkeypatch, tmp_path) -> None:
    nonce = bytes.fromhex("12" * 32)
    measurement = bytes.fromhex("34" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [_build_attest_response(nonce, measurement, generation=5)],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=False,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=measurement,
                    generation=5,
                    storage_state=2,
                    persisted_generation=4,
                    witness_generation=5,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                    storage_reason="rollback_detected",
                ),
                _build_infer_status_response(
                    ready=False,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=measurement,
                    generation=5,
                    storage_state=2,
                    persisted_generation=4,
                    witness_generation=5,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                    storage_reason="rollback_detected",
                ),
            ],
        },
        json_responses={},
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    engine = TEEEngine(
        Settings(
            policy_engine="tee",
            ta_attestation_public_key_path=str(key_path),
            ta_require_attestation_verification=True,
        )
    )

    status = engine.get_secure_inference_status()

    assert status.ready is False
    assert status.storage_state == "degraded"
    assert status.storage_reason == "rollback_detected"
    assert status.persisted_generation == 4
    assert status.witness_generation == 5
    assert status.binding_hash == "de" * 32
    assert status.encoder_load_epoch == 3
    assert status.head_load_epoch == 4
    assert status.message == "Protected secure inference pipeline is not ready (rollback_detected)"
    assert status.attested is not None
    assert status.attested.storage_state == "ready"
    assert status.attested_consistent is False
    assert status.attested_consistency_reason == (
        "Attested runtime snapshot does not match live secure runtime status (storage_state)"
    )


def test_tee_engine_marks_attestation_failed_on_runtime_snapshot_mismatch(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("21" * 32)
    measurement = bytes.fromhex("43" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [_build_attest_response(nonce, measurement, generation=5)],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=measurement,
                    generation=5,
                    storage_state=1,
                    persisted_generation=5,
                    witness_generation=5,
                    binding_hash=bytes.fromhex("ef" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=measurement,
                    generation=5,
                    storage_state=1,
                    persisted_generation=5,
                    witness_generation=5,
                    binding_hash=bytes.fromhex("ef" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
            ],
        },
        json_responses={},
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    engine = TEEEngine(
        Settings(
            policy_engine="tee",
            ta_attestation_public_key_path=str(key_path),
            ta_require_attestation_verification=True,
        )
    )

    status = engine.get_secure_inference_status()

    assert engine.get_attestation_report().state == AttestationState.FAILED
    assert engine.get_attestation_report().message == (
        "Attested runtime snapshot does not match live secure runtime status (binding_hash)"
    )
    assert status.attested_consistent is False
    assert status.attested_consistency_reason == (
        "Attested runtime snapshot does not match live secure runtime status (binding_hash)"
    )


def test_tee_engine_exposes_runtime_snapshot_mismatch_when_verification_not_required(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("31" * 32)
    measurement = bytes.fromhex("53" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [_build_attest_response(nonce, measurement, generation=6)],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=measurement,
                    generation=6,
                    storage_state=1,
                    persisted_generation=6,
                    witness_generation=6,
                    binding_hash=bytes.fromhex("ab" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=4,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("44" * 32),
                    head_measurement=measurement,
                    generation=6,
                    storage_state=1,
                    persisted_generation=6,
                    witness_generation=6,
                    binding_hash=bytes.fromhex("ab" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
            ],
        },
        json_responses={},
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    engine = TEEEngine(
        Settings(
            policy_engine="tee",
            ta_attestation_public_key_path=str(key_path),
            ta_require_attestation_verification=False,
        )
    )

    status = engine.get_secure_inference_status()

    assert engine.get_attestation_report().state == AttestationState.VERIFIED
    assert status.attested_consistent is False
    assert status.attested_consistency_reason == (
        "Attested runtime snapshot does not match live secure runtime status (binding_hash)"
    )
