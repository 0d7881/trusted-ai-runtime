"""Split tests from legacy test_tee_engine module: test_prompt_probe.py."""

from __future__ import annotations

import pytest

from backend.app.core.config import Settings
from backend.app.core.types import AttestationState
from backend.app.policy.tee_engine import TEEEngine
from backend.app.policy.tee_runtime import protocol
from backend.app.policy.tee_runtime.inference import (
    SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE,
    SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE,
    SECURE_INFERENCE_STATUS_INVALID_MESSAGE,
    refresh_secure_inference_status,
)
from backend.tests.support.tee_engine import (
    _PROTOCOL_PROBE_PAYLOAD,
    FakeClient,
    _build_attest_response,
    _build_infer_result_response,
    _build_infer_status_response,
    _patch_runtime_client,
    _write_attestation_public_key,
)


def test_tee_engine_prompt_status_rejects_non_prompt_probe_origin(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("22" * 32)
    measurement = bytes.fromhex("aa" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    raw_vector_probe = _build_infer_result_response(
        1,
        0.91,
        bytes.fromhex("bb" * 32),
        measurement,
        generation=4,
        execution_input_origin=3,
    )
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [_build_attest_response(nonce, measurement, generation=4)],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
            ],
            protocol.CMD_INFER_RISK: [
                raw_vector_probe,
                raw_vector_probe,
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

    status = engine.get_prompt_inference_status()

    assert status.ready is True
    assert status.message == SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE
    assert status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE
    with pytest.raises(RuntimeError, match="protocol is incompatible"):
        engine.infer_risk_from_prompt("salary review", 0.65)


def test_tee_engine_marks_legacy_infer_result_as_protocol_incompatible(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("29" * 32)
    measurement = bytes.fromhex("aa" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    legacy_response = _build_infer_result_response(
        1,
        0.91,
        bytes.fromhex("bb" * 32),
        measurement,
        generation=4,
    )[:-40]
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [_build_attest_response(nonce, measurement, generation=4)],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=5,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=5,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=5,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=5,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=5,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
            ],
            protocol.CMD_INFER_RISK: [
                legacy_response,
                legacy_response,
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

    assert engine.supports_secure_inference() is True
    status = engine.get_secure_inference_status()
    prompt_status = engine.get_prompt_inference_status()
    assert status.ready is True
    assert status.message is None
    assert status.prompt_probe_blocker is None
    assert prompt_status.message == SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE
    assert prompt_status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE
    with pytest.raises(RuntimeError, match=SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE):
        engine.infer_risk_from_prompt("salary review", 0.65)


def test_tee_engine_marks_invalid_probe_header_as_protocol_incompatible(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("38" * 32)
    measurement = bytes.fromhex("aa" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [_build_attest_response(nonce, measurement, generation=4)],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                )
            ],
        },
        json_responses={},
        probe_exception=RuntimeError(protocol.INVALID_TA_PROTOCOL_HEADER_MESSAGE),
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    settings = Settings(
        policy_engine="tee",
        ta_attestation_public_key_path=str(key_path),
        ta_require_attestation_verification=True,
    )
    engine = TEEEngine(settings)

    status = engine.get_prompt_inference_status()

    assert status.ready is True
    assert status.message == SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE
    assert status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE
    assert fake_client.closed is True


def test_tee_engine_marks_zero_length_probe_response_as_protocol_incompatible(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("3a" * 32)
    measurement = bytes.fromhex("aa" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [_build_attest_response(nonce, measurement, generation=4)],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                )
            ],
            protocol.CMD_INFER_RISK: [b""],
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

    status = engine.get_prompt_inference_status()

    assert status.ready is True
    assert status.message == SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE
    assert status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE
    assert fake_client.closed is True


def test_refresh_secure_inference_status_marks_invalid_header_as_invalid() -> None:
    class InvalidStatusHeaderClient(FakeClient):
        def send_recv(self, cmd: int, payload: bytes) -> bytes:
            if cmd == protocol.CMD_INFER_STATUS:
                raise RuntimeError(protocol.INVALID_TA_PROTOCOL_HEADER_MESSAGE)
            return super().send_recv(cmd, payload)

    fake_client = InvalidStatusHeaderClient(
        send_responses={
            protocol.CMD_INFER_STATUS: [],
        },
        json_responses={},
    )

    supported, status = refresh_secure_inference_status(fake_client)

    assert supported is False
    assert status.ready is False
    assert status.message == SECURE_INFERENCE_STATUS_INVALID_MESSAGE
    assert fake_client.closed is True


def test_tee_engine_base_status_does_not_probe_prompt_protocol(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("39" * 32)
    measurement = bytes.fromhex("aa" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [_build_attest_response(nonce, measurement, generation=4)],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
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

    assert status.ready is True
    assert status.prompt_probe_blocker is None
    probe_calls = [
        call
        for call in fake_client.send_calls
        if call == (protocol.CMD_INFER_RISK, _PROTOCOL_PROBE_PAYLOAD)
    ]
    assert len(probe_calls) == 0


def test_tee_engine_prompt_status_refreshes_live_runtime_view_when_cached_ready(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("3b" * 32)
    measurement = bytes.fromhex("aa" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [
                _build_attest_response(
                    nonce,
                    measurement,
                    generation=4,
                    binding_hash="de" * 32,
                )
            ],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    persisted_generation=4,
                    witness_generation=4,
                    binding_hash=bytes.fromhex("de" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    persisted_generation=4,
                    witness_generation=4,
                    binding_hash=bytes.fromhex("de" * 32),
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=5,
                    persisted_generation=5,
                    witness_generation=5,
                    binding_hash=bytes.fromhex("ef" * 32),
                    encoder_load_epoch=4,
                    head_load_epoch=5,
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

    prompt_status = engine.get_prompt_inference_status()

    infer_status_calls = [
        call for call in fake_client.send_calls if call[0] == protocol.CMD_INFER_STATUS
    ]
    probe_calls = [
        call
        for call in fake_client.send_calls
        if call == (protocol.CMD_INFER_RISK, _PROTOCOL_PROBE_PAYLOAD)
    ]
    assert len(infer_status_calls) == 4
    assert len(probe_calls) == 2
    assert prompt_status.binding_hash == "ef" * 32
    assert prompt_status.generation == 5
    assert prompt_status.encoder_load_epoch == 4
    assert prompt_status.head_load_epoch == 5
    assert engine._secure_inference_status.binding_hash == "ef" * 32
    assert engine._secure_inference_status.generation == 5
    assert engine._secure_inference_status.encoder_load_epoch == 4
    assert engine._secure_inference_status.head_load_epoch == 5
    assert prompt_status.attested is not None
    assert prompt_status.attested.binding_hash == "de" * 32
    assert prompt_status.attested_consistent is False
    assert prompt_status.attested_consistency_reason == (
        "Attested runtime snapshot does not match live secure runtime status (generation)"
    )
    assert engine.get_attestation_report().state == AttestationState.FAILED


def test_tee_engine_prompt_status_writeback_blocks_direct_infer_after_refresh_degradation(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("3c" * 32)
    measurement = bytes.fromhex("aa" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [
                _build_attest_response(
                    nonce,
                    measurement,
                    generation=4,
                    binding_hash="de" * 32,
                )
            ],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    persisted_generation=4,
                    witness_generation=4,
                    binding_hash=bytes.fromhex("de" * 32),
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    persisted_generation=4,
                    witness_generation=4,
                    binding_hash=bytes.fromhex("de" * 32),
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=False,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=5,
                    persisted_generation=4,
                    witness_generation=5,
                    binding_hash=bytes.fromhex("ef" * 32),
                    storage_state=2,
                    encoder_load_epoch=4,
                    head_load_epoch=5,
                    storage_reason="sealed storage missing",
                ),
            ],
            protocol.CMD_INFER_RISK: [
                _build_infer_result_response(
                    1,
                    0.91,
                    bytes.fromhex("bb" * 32),
                    measurement,
                    generation=4,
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

    prompt_status = engine.get_prompt_inference_status()

    assert prompt_status.ready is False
    assert prompt_status.generation == 5
    assert prompt_status.binding_hash == "ef" * 32
    assert prompt_status.storage_state == "degraded"
    assert prompt_status.storage_reason == "sealed storage missing"
    assert (
        prompt_status.message
        == "Protected secure inference pipeline is not ready (sealed storage missing)"
    )
    assert engine._secure_inference_status.ready is False
    assert engine._secure_inference_status.generation == 5
    assert engine._secure_inference_status.binding_hash == "ef" * 32
    assert engine._secure_inference_status.storage_state == "degraded"
    with pytest.raises(RuntimeError, match="sealed storage missing"):
        engine.infer_risk_from_features((0.2, 0.8), 0.65)
    assert [
        call for call in fake_client.send_calls if call[0] == protocol.CMD_REGISTER_SHARED_MEM
    ] == []


def test_tee_engine_marks_probe_status_error_as_protocol_incompatible_when_runtime_stays_ready(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("2c" * 32)
    measurement = bytes.fromhex("aa" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [_build_attest_response(nonce, measurement, generation=4)],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
            ],
            protocol.CMD_INFER_RISK: [
                bytes([0x01]),
                bytes([0x01]),
                bytes([0x01]),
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

    assert engine.supports_secure_inference() is True
    status = engine.get_prompt_inference_status()
    assert status.ready is True
    assert status.message == SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE
    assert status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE
    assert fake_client.closed is False
    with pytest.raises(RuntimeError, match="protocol is incompatible"):
        engine.infer_risk_from_prompt("salary review", 0.65)


def test_tee_engine_keeps_probe_status_error_recoverable_after_runtime_drift(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("2f" * 32)
    measurement = bytes.fromhex("aa" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [_build_attest_response(nonce, measurement, generation=4)],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=5,
                    persisted_generation=5,
                    witness_generation=5,
                    binding_hash=bytes.fromhex("ef" * 32),
                    storage_state=1,
                    encoder_load_epoch=4,
                    head_load_epoch=5,
                ),
            ],
            protocol.CMD_INFER_RISK: [bytes([0x01])],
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

    status = engine.get_prompt_inference_status()

    status_calls = [call for call in fake_client.send_calls if call[0] == protocol.CMD_INFER_STATUS]
    assert status.ready is True
    assert status.generation == 5
    assert status.binding_hash == "ef" * 32
    assert status.encoder_load_epoch == 4
    assert status.head_load_epoch == 5
    assert status.message == SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE
    assert status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE
    assert status.attested is not None
    assert status.attested.binding_hash == "de" * 32
    assert status.attested_consistent is False
    assert status.attested_consistency_reason == (
        "Attested runtime snapshot does not match live secure runtime status (generation)"
    )
    assert len(status_calls) == 3


def test_tee_engine_preserves_refreshed_runtime_truth_after_probe_status_error_degradation(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("2e" * 32)
    measurement = bytes.fromhex("aa" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [
                _build_attest_response(
                    nonce,
                    measurement,
                    generation=4,
                    binding_hash="de" * 32,
                )
            ],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    persisted_generation=4,
                    witness_generation=4,
                    binding_hash=bytes.fromhex("de" * 32),
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=True,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=4,
                    persisted_generation=4,
                    witness_generation=4,
                    binding_hash=bytes.fromhex("de" * 32),
                    storage_state=1,
                    encoder_load_epoch=3,
                    head_load_epoch=4,
                ),
                _build_infer_status_response(
                    ready=False,
                    feature_dim=2,
                    hidden_dim=3,
                    output_dim=2,
                    encoder_measurement=bytes.fromhex("bb" * 32),
                    head_measurement=measurement,
                    generation=5,
                    persisted_generation=4,
                    witness_generation=5,
                    binding_hash=bytes.fromhex("ef" * 32),
                    storage_state=2,
                    encoder_load_epoch=4,
                    head_load_epoch=5,
                    storage_reason="sealed storage missing",
                ),
            ],
            protocol.CMD_INFER_RISK: [bytes([0x01])],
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

    status = engine.get_prompt_inference_status()

    status_calls = [call for call in fake_client.send_calls if call[0] == protocol.CMD_INFER_STATUS]
    assert status.ready is False
    assert status.generation == 5
    assert status.binding_hash == "ef" * 32
    assert status.storage_state == "degraded"
    assert status.storage_reason == "sealed storage missing"
    assert (
        status.message
        == "Protected secure inference pipeline is not ready (sealed storage missing)"
    )
    assert status.prompt_probe_blocker is None
    assert status.attested is not None
    assert status.attested.binding_hash == "de" * 32
    assert status.attested_consistent is False
    assert status.attested_consistency_reason == (
        "Attested runtime snapshot does not match live secure runtime status (generation)"
    )
    assert engine._secure_inference_status.ready is False
    assert engine._secure_inference_status.generation == 5
    assert engine._secure_inference_status.binding_hash == "ef" * 32
    assert engine._secure_inference_status.storage_state == "degraded"
    assert len(status_calls) == 3
