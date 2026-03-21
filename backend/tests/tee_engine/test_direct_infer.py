"""Split tests from legacy test_tee_engine module: test_direct_infer.py."""

from __future__ import annotations

import struct

import pytest

from backend.app.core.config import Settings
from backend.app.core.execution_binding import (
    ExecutionInputOrigin,
    ExecutionMode,
)
from backend.app.core.types import RiskLevel
from backend.app.policy.tee_engine import TEEEngine
from backend.app.policy.tee_runtime import protocol
from backend.app.policy.tee_runtime.inference import (
    infer_risk_from_raw_vector,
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


def test_tee_engine_secure_inference_always_uses_shared_memory(monkeypatch, tmp_path) -> None:
    nonce = bytes.fromhex("99" * 32)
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
            protocol.CMD_REGISTER_SHARED_MEM: [bytes([protocol.STATUS_OK])],
            protocol.CMD_INFER_RISK: [
                _build_infer_result_response(
                    1,
                    0.91,
                    bytes.fromhex("bb" * 32),
                    measurement,
                    generation=4,
                    buffer_epoch=2,
                    execution_input_origin=2,
                ),
            ],
            protocol.CMD_RELEASE_SHARED_MEM: [bytes([protocol.STATUS_OK])],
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

    decision = engine.infer_risk_from_features((0.2, 0.8), 0.65)

    assert decision.risk_level == RiskLevel.SENSITIVE
    assert decision.encoder_measurement == "bb" * 32
    assert decision.head_measurement == measurement.hex()
    assert decision.generation == 4
    assert decision.buffer_zeroized is True
    assert decision.buffer_epoch == 2
    assert decision.execution_input_origin == ExecutionInputOrigin.SHARED_BUFFER
    assert decision.execution_binding is not None
    assert decision.execution_binding.mode == ExecutionMode.SHARED_BUFFER_INFERENCE
    assert decision.execution_binding.runtime_binding_hash == "dd" * 32
    assert decision.execution_binding.encoder_load_epoch == 3
    assert decision.execution_binding.head_load_epoch == 4
    assert [cmd for cmd, _ in fake_client.send_calls][-3:] == [
        protocol.CMD_REGISTER_SHARED_MEM,
        protocol.CMD_INFER_RISK,
        protocol.CMD_RELEASE_SHARED_MEM,
    ]
    assert fake_client.send_calls[-2][1][:2] == bytes([0x01, 0x00])


def test_raw_vector_inference_helper_preserves_direct_vector_contract() -> None:
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_INFER_RISK: [
                _build_infer_result_response(
                    1,
                    0.91,
                    bytes.fromhex("bb" * 32),
                    bytes.fromhex("aa" * 32),
                    generation=4,
                    execution_input_origin=3,
                )
            ]
        },
        json_responses={},
    )

    decision = infer_risk_from_raw_vector(fake_client, (0.2, 0.8), 0.65)

    assert decision.risk_level == RiskLevel.SENSITIVE
    assert decision.execution_input_origin == ExecutionInputOrigin.RAW_VECTOR
    assert decision.execution_binding is not None
    assert decision.execution_binding.mode == ExecutionMode.RAW_VECTOR_INFERENCE
    assert decision.execution_binding.runtime_binding_hash == "dd" * 32
    assert fake_client.send_calls == [
        (
            protocol.CMD_INFER_RISK,
            bytes([protocol.INFER_INPUT_RAW_VECTOR_TAG, 0x00])
            + struct.pack("<If2f", 2, 0.65, 0.2, 0.8),
        )
    ]


def test_tee_engine_prompt_inference_omits_execution_proof_by_default(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("11" * 32)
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
            protocol.CMD_INFER_RISK: [
                _build_infer_result_response(
                    1,
                    0.91,
                    bytes.fromhex("bb" * 32),
                    measurement,
                    generation=4,
                    execution_proof=bytes(32),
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

    decision = engine.infer_risk_from_prompt("salary review", 0.65)

    assert decision.risk_level == RiskLevel.SENSITIVE
    assert decision.execution_proof is None
    assert decision.execution_input_origin == ExecutionInputOrigin.PROMPT
    assert decision.execution_binding is not None
    assert decision.execution_binding.mode == ExecutionMode.PROMPT_INFERENCE
    assert decision.execution_binding.runtime_binding_hash == "dd" * 32
    assert fake_client.send_calls[-1][0] == protocol.CMD_INFER_RISK
    assert fake_client.send_calls[-1][1][:2] == bytes([0x02, 0x00])


def test_tee_engine_prompt_infer_reuses_prechecked_prompt_status(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("12" * 32)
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
    decision = engine.infer_risk_from_prompt(
        "salary review",
        0.65,
        prechecked_status=prompt_status,
    )

    status_calls = [call for call in fake_client.send_calls if call[0] == protocol.CMD_INFER_STATUS]
    probe_calls = [
        call
        for call in fake_client.send_calls
        if call == (protocol.CMD_INFER_RISK, _PROTOCOL_PROBE_PAYLOAD)
    ]
    infer_calls = [
        call
        for call in fake_client.send_calls
        if call[0] == protocol.CMD_INFER_RISK and call[1] != _PROTOCOL_PROBE_PAYLOAD
    ]
    assert prompt_status.prompt_probe_blocker is None
    assert decision.risk_level == RiskLevel.SENSITIVE
    assert len(status_calls) == 4
    assert len(probe_calls) == 1
    assert len(infer_calls) == 1


def test_tee_engine_prompt_infer_reprobes_after_reconnect_instead_of_reusing_prechecked_status(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("13" * 32)
    measurement = bytes.fromhex("aa" * 32)
    refreshed_measurement = bytes.fromhex("cc" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    clients = [
        FakeClient(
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
        ),
        FakeClient(
            send_responses={
                protocol.CMD_ATTEST: [
                    _build_attest_response(
                        nonce,
                        refreshed_measurement,
                        generation=7,
                        binding_hash="ef" * 32,
                    )
                ],
                protocol.CMD_INFER_STATUS: [
                    _build_infer_status_response(
                        ready=True,
                        feature_dim=2,
                        hidden_dim=3,
                        output_dim=2,
                        encoder_measurement=bytes.fromhex("bb" * 32),
                        head_measurement=refreshed_measurement,
                        generation=7,
                        storage_state=1,
                        binding_hash=bytes.fromhex("ef" * 32),
                        encoder_load_epoch=5,
                        head_load_epoch=6,
                    )
                ],
                protocol.CMD_INFER_RISK: [
                    _build_infer_result_response(
                        1,
                        0.91,
                        bytes.fromhex("bb" * 32),
                        refreshed_measurement,
                        generation=7,
                    )
                ],
            },
            json_responses={},
        ),
    ]
    monkeypatch.setattr(
        "backend.app.policy.tee_engine.TASocketClient",
        lambda *args, **kwargs: clients.pop(0),
    )
    monkeypatch.setattr(
        "backend.app.policy.tee_runtime.attestation.os.urandom",
        lambda _: nonce,
    )
    monkeypatch.setattr(
        "backend.app.policy.tee_runtime.attestation._verify_quote",
        lambda *args, **kwargs: True,
    )

    settings = Settings(
        policy_engine="tee",
        ta_attestation_public_key_path=str(key_path),
        ta_require_attestation_verification=True,
    )
    engine = TEEEngine(settings)
    first_client = engine._client

    prompt_status = engine.get_prompt_inference_status()
    assert first_client is not None
    first_client.close()

    decision = engine.infer_risk_from_prompt(
        "salary review",
        0.65,
        prechecked_status=prompt_status,
    )

    assert engine._client is not first_client
    assert engine.measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().attested_runtime is not None
    assert engine.get_attestation_report().attested_runtime.binding_hash == "ef" * 32
    assert decision.risk_level == RiskLevel.SENSITIVE
    assert any(
        call == (protocol.CMD_INFER_RISK, _PROTOCOL_PROBE_PAYLOAD)
        for call in engine._client.send_calls
    )


def test_tee_engine_prompt_infer_fails_closed_when_reconnect_invalidates_prechecked_status(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("14" * 32)
    measurement = bytes.fromhex("aa" * 32)
    refreshed_measurement = bytes.fromhex("cc" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    clients = [
        FakeClient(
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
        ),
        FakeClient(
            send_responses={
                protocol.CMD_ATTEST: [
                    _build_attest_response(
                        nonce,
                        refreshed_measurement,
                        generation=7,
                        binding_hash="ef" * 32,
                    )
                ],
                protocol.CMD_INFER_STATUS: [
                    _build_infer_status_response(
                        ready=True,
                        feature_dim=2,
                        hidden_dim=3,
                        output_dim=2,
                        encoder_measurement=bytes.fromhex("bb" * 32),
                        head_measurement=refreshed_measurement,
                        generation=7,
                        storage_state=1,
                        binding_hash=bytes.fromhex("ef" * 32),
                        encoder_load_epoch=5,
                        head_load_epoch=6,
                    )
                ],
            },
            json_responses={},
            probe_exception=TimeoutError("timed out"),
        ),
    ]
    monkeypatch.setattr(
        "backend.app.policy.tee_engine.TASocketClient",
        lambda *args, **kwargs: clients.pop(0),
    )
    monkeypatch.setattr(
        "backend.app.policy.tee_runtime.attestation.os.urandom",
        lambda _: nonce,
    )
    monkeypatch.setattr(
        "backend.app.policy.tee_runtime.attestation._verify_quote",
        lambda *args, **kwargs: True,
    )

    settings = Settings(
        policy_engine="tee",
        ta_attestation_public_key_path=str(key_path),
        ta_require_attestation_verification=True,
    )
    engine = TEEEngine(settings)
    first_client = engine._client

    prompt_status = engine.get_prompt_inference_status()
    assert first_client is not None
    first_client.close()

    with pytest.raises(RuntimeError, match="protocol probe timed out"):
        engine.infer_risk_from_prompt(
            "salary review",
            0.65,
            prechecked_status=prompt_status,
        )

    assert engine._client is not first_client
    assert engine.measurement == refreshed_measurement.hex()
    assert any(
        call == (protocol.CMD_INFER_RISK, _PROTOCOL_PROBE_PAYLOAD)
        for call in engine._client.send_calls
    )
    assert not any(
        call[0] == protocol.CMD_INFER_RISK and call[1] != _PROTOCOL_PROBE_PAYLOAD
        for call in engine._client.send_calls
    )


def test_tee_engine_prompt_inference_rejects_invalid_execution_input_origin(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("21" * 32)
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
            protocol.CMD_INFER_RISK: [
                _build_infer_result_response(
                    1,
                    0.91,
                    bytes.fromhex("bb" * 32),
                    measurement,
                    generation=4,
                    execution_input_origin=9,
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

    with pytest.raises(
        RuntimeError,
        match="Secure inference response has invalid execution input origin",
    ):
        engine.infer_risk_from_prompt("salary review", 0.65)


def test_tee_engine_shared_buffer_inference_ignores_prompt_probe_blocker(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("4d" * 32)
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
            protocol.CMD_REGISTER_SHARED_MEM: [bytes([protocol.STATUS_OK])],
            protocol.CMD_INFER_RISK: [
                _build_infer_result_response(
                    1,
                    0.91,
                    bytes.fromhex("bb" * 32),
                    measurement,
                    generation=4,
                    buffer_epoch=2,
                    execution_input_origin=2,
                ),
            ],
            protocol.CMD_RELEASE_SHARED_MEM: [bytes([protocol.STATUS_OK])],
        },
        json_responses={},
        probe_exception=TimeoutError("timed out"),
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    settings = Settings(
        policy_engine="tee",
        ta_attestation_public_key_path=str(key_path),
        ta_require_attestation_verification=True,
    )
    engine = TEEEngine(settings)

    decision = engine.infer_risk_from_features((0.2, 0.8), 0.65)

    assert decision.risk_level == RiskLevel.SENSITIVE
    assert decision.execution_input_origin == ExecutionInputOrigin.SHARED_BUFFER
    probe_calls = [
        call
        for call in fake_client.send_calls
        if call == (protocol.CMD_INFER_RISK, _PROTOCOL_PROBE_PAYLOAD)
    ]
    assert probe_calls == []
    assert [cmd for cmd, _ in fake_client.send_calls][-3:] == [
        protocol.CMD_REGISTER_SHARED_MEM,
        protocol.CMD_INFER_RISK,
        protocol.CMD_RELEASE_SHARED_MEM,
    ]


def test_tee_engine_refreshes_not_ready_status_before_prompt_infer(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("2b" * 32)
    measurement = bytes.fromhex("aa" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [_build_attest_response(nonce, measurement, generation=4)],
            protocol.CMD_INFER_STATUS: [
                _build_infer_status_response(
                    ready=False,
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
    initial_status_calls = [
        call for call in fake_client.send_calls if call[0] == protocol.CMD_INFER_STATUS
    ]
    assert len(initial_status_calls) == 1

    decision = engine.infer_risk_from_prompt("salary review", 0.65)

    assert decision.risk_level == RiskLevel.SENSITIVE
    refreshed_status_calls = [
        call for call in fake_client.send_calls if call[0] == protocol.CMD_INFER_STATUS
    ]
    assert len(refreshed_status_calls) == 3
    assert fake_client.send_calls[-1][0] == protocol.CMD_INFER_RISK
    assert fake_client.send_calls[-1][1][:2] == bytes([0x02, 0x00])


def test_tee_engine_shared_buffer_inference_rejects_zero_buffer_epoch(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("31" * 32)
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
            protocol.CMD_REGISTER_SHARED_MEM: [bytes([protocol.STATUS_OK])],
            protocol.CMD_INFER_RISK: [
                _build_infer_result_response(
                    1,
                    0.91,
                    bytes.fromhex("bb" * 32),
                    measurement,
                    generation=4,
                    buffer_epoch=0,
                    execution_input_origin=2,
                    execution_binding_digest=bytes.fromhex("aa" * 32),
                ),
            ],
            protocol.CMD_RELEASE_SHARED_MEM: [bytes([protocol.STATUS_OK])],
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

    with pytest.raises(RuntimeError, match="positive buffer_epoch"):
        engine.infer_risk_from_features((0.2, 0.8), 0.65)
