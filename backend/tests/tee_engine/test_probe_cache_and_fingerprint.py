"""Split tests from legacy test_tee_engine module: test_probe_cache_and_fingerprint.py."""

from __future__ import annotations

from backend.app.core.config import Settings
from backend.app.core.types import RiskLevel
from backend.app.policy.tee_engine import TEEEngine
from backend.app.policy.tee_runtime import protocol
from backend.app.policy.tee_runtime.inference import (
    SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE,
    SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE,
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


def test_tee_engine_reprobes_successful_prompt_probe_across_new_engines(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("3a" * 32)
    measurement = bytes.fromhex("aa" * 32)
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
            socket_instance_identity=(3, 3, 3),
        ),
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
            socket_instance_identity=(3, 3, 3),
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

    first_engine = TEEEngine(settings)
    second_engine = TEEEngine(settings)

    assert first_engine.get_prompt_inference_status().prompt_probe_blocker is None
    assert second_engine.get_prompt_inference_status().prompt_probe_blocker is None

    first_probe_calls = [
        call
        for call in first_engine._client.send_calls
        if call == (protocol.CMD_INFER_RISK, _PROTOCOL_PROBE_PAYLOAD)
    ]
    second_probe_calls = [
        call
        for call in second_engine._client.send_calls
        if call == (protocol.CMD_INFER_RISK, _PROTOCOL_PROBE_PAYLOAD)
    ]
    assert len(first_probe_calls) == 1
    assert len(second_probe_calls) == 1


def test_tee_engine_reports_prompt_probe_regression_after_previous_success(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("3c" * 32)
    measurement = bytes.fromhex("aa" * 32)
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
            socket_instance_identity=(4, 4, 4),
        ),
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
            probe_exception=TimeoutError("timed out"),
            socket_instance_identity=(4, 4, 4),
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

    first_engine = TEEEngine(settings)
    second_engine = TEEEngine(settings)

    assert first_engine.get_prompt_inference_status().prompt_probe_blocker is None
    degraded_status = second_engine.get_prompt_inference_status(use_cached_recoverable_blocker=True)

    first_probe_calls = [
        call
        for call in first_engine._client.send_calls
        if call == (protocol.CMD_INFER_RISK, _PROTOCOL_PROBE_PAYLOAD)
    ]
    second_probe_calls = [
        call
        for call in second_engine._client.send_calls
        if call == (protocol.CMD_INFER_RISK, _PROTOCOL_PROBE_PAYLOAD)
    ]
    assert degraded_status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE
    assert len(first_probe_calls) == 1
    assert len(second_probe_calls) == 1


def test_tee_engine_does_not_reuse_stable_prompt_probe_cache_across_runtime_instances(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("3b" * 32)
    measurement = bytes.fromhex("aa" * 32)
    legacy_response = bytes([protocol.STATUS_OK, 0x01]) + bytes(32)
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
                protocol.CMD_INFER_RISK: [
                    legacy_response,
                    legacy_response,
                ],
            },
            json_responses={},
            socket_instance_identity=(30, 30, 30),
        ),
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
            socket_instance_identity=(31, 31, 31),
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

    first_engine = TEEEngine(settings)
    second_engine = TEEEngine(settings)

    first_status = first_engine.get_prompt_inference_status()
    second_status = second_engine.get_prompt_inference_status()

    assert first_status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE
    assert second_status.prompt_probe_blocker is None
    assert any(cmd == protocol.CMD_INFER_RISK for cmd, _ in first_engine._client.send_calls)
    assert any(cmd == protocol.CMD_INFER_RISK for cmd, _ in second_engine._client.send_calls)


def test_tee_engine_does_not_reuse_stable_prompt_probe_cache_on_binding_change(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("3d" * 32)
    measurement = bytes.fromhex("aa" * 32)
    legacy_response = bytes([protocol.STATUS_OK, 0x01]) + bytes(32)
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
                        persisted_generation=4,
                        witness_generation=4,
                        binding_hash=bytes.fromhex("de" * 32),
                        execution_binding_hash=bytes.fromhex("f1" * 32),
                        encoder_load_epoch=3,
                        head_load_epoch=4,
                    )
                ],
                protocol.CMD_INFER_RISK: [
                    legacy_response,
                    legacy_response,
                ],
            },
            json_responses={},
            socket_instance_identity=(32, 32, 32),
        ),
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
                        persisted_generation=4,
                        witness_generation=4,
                        binding_hash=bytes.fromhex("ef" * 32),
                        execution_binding_hash=bytes.fromhex("f2" * 32),
                        encoder_load_epoch=3,
                        head_load_epoch=4,
                    )
                ],
            },
            json_responses={},
            socket_instance_identity=(32, 32, 32),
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

    first_engine = TEEEngine(settings)
    second_engine = TEEEngine(settings)

    first_status = first_engine.get_prompt_inference_status()
    second_status = second_engine.get_prompt_inference_status()

    assert first_status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_INCOMPATIBLE_MESSAGE
    assert second_status.prompt_probe_blocker is None
    assert any(
        call == (protocol.CMD_INFER_RISK, _PROTOCOL_PROBE_PAYLOAD)
        for call in second_engine._client.send_calls
    )


def test_tee_engine_reprobes_when_runtime_probe_fingerprint_changes(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("4e" * 32)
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

    first_status = engine.get_prompt_inference_status()
    engine.get_secure_inference_status()
    second_status = engine.get_prompt_inference_status()

    assert first_status.encoder_load_epoch == 3
    assert second_status.encoder_load_epoch == 5
    probe_calls = [
        call
        for call in fake_client.send_calls
        if call == (protocol.CMD_INFER_RISK, _PROTOCOL_PROBE_PAYLOAD)
    ]
    assert len(probe_calls) == 2


def test_tee_engine_reprobes_when_prompt_probe_followup_status_drifted(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("5a" * 32)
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
                    execution_binding_hash=bytes.fromhex("ef" * 32),
                    storage_state=1,
                    encoder_load_epoch=5,
                    head_load_epoch=6,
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
                    execution_binding_hash=bytes.fromhex("ef" * 32),
                    storage_state=1,
                    encoder_load_epoch=5,
                    head_load_epoch=6,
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

    status = engine.get_prompt_inference_status()

    probe_calls = [
        call
        for call in fake_client.send_calls
        if call == (protocol.CMD_INFER_RISK, _PROTOCOL_PROBE_PAYLOAD)
    ]
    assert status.ready is True
    assert status.prompt_probe_blocker is None
    assert status.generation == 5
    assert status.binding_hash == "ef" * 32
    assert status.encoder_load_epoch == 5
    assert status.head_load_epoch == 6
    assert len(probe_calls) == 2


def test_tee_engine_prompt_infer_reprobes_when_prechecked_status_runtime_drifted(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("5b" * 32)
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
                    execution_binding_hash=bytes.fromhex("ef" * 32),
                    storage_state=1,
                    encoder_load_epoch=5,
                    head_load_epoch=6,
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
                    execution_binding_hash=bytes.fromhex("ef" * 32),
                    storage_state=1,
                    encoder_load_epoch=5,
                    head_load_epoch=6,
                ),
            ],
            protocol.CMD_INFER_RISK: [
                _build_infer_result_response(
                    1,
                    0.91,
                    bytes.fromhex("bb" * 32),
                    measurement,
                    generation=5,
                    execution_runtime_binding_hash=bytes.fromhex("ef" * 32),
                    encoder_load_epoch=5,
                    head_load_epoch=6,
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
    assert decision.execution_binding is not None
    assert decision.execution_binding.runtime_generation == 5
    assert decision.execution_binding.runtime_binding_hash == "ef" * 32
    assert len(probe_calls) == 2
    assert len(infer_calls) == 1


def test_tee_engine_throttles_recoverable_probe_failures_across_client_reconnects(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("5d" * 32)
    measurement = bytes.fromhex("aa" * 32)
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
            probe_exception=TimeoutError("timed out"),
            socket_instance_identity=(5, 5, 5),
        ),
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
            probe_exception=TimeoutError("timed out"),
            socket_instance_identity=(5, 5, 5),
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

    first_engine = TEEEngine(settings)
    second_engine = TEEEngine(settings)

    first_status = first_engine.get_prompt_inference_status(use_cached_recoverable_blocker=True)
    second_status = second_engine.get_prompt_inference_status(use_cached_recoverable_blocker=True)

    assert first_status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE
    assert second_status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE
    assert any(cmd == protocol.CMD_INFER_RISK for cmd, _ in first_engine._client.send_calls)
    assert not any(cmd == protocol.CMD_INFER_RISK for cmd, _ in second_engine._client.send_calls)


def test_tee_engine_does_not_reuse_validation_probe_cache_across_runtime_instances(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("5a" * 32)
    measurement = bytes.fromhex("aa" * 32)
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
            probe_exception=TimeoutError("timed out"),
            socket_instance_identity=(50, 50, 50),
        ),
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
            socket_instance_identity=(51, 51, 51),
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

    first_engine = TEEEngine(settings)
    second_engine = TEEEngine(settings)

    first_status = first_engine.get_prompt_inference_status(use_cached_recoverable_blocker=True)
    second_status = second_engine.get_prompt_inference_status(use_cached_recoverable_blocker=True)

    assert first_status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE
    assert second_status.prompt_probe_blocker is None
    assert any(cmd == protocol.CMD_INFER_RISK for cmd, _ in first_engine._client.send_calls)
    assert any(cmd == protocol.CMD_INFER_RISK for cmd, _ in second_engine._client.send_calls)


def test_tee_engine_prompt_infer_ignores_validation_recoverable_probe_cache(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("5f" * 32)
    measurement = bytes.fromhex("aa" * 32)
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
            probe_exception=TimeoutError("timed out"),
            socket_instance_identity=(6, 6, 6),
        ),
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
                protocol.CMD_INFER_RISK: [
                    _build_infer_result_response(
                        1,
                        0.91,
                        bytes.fromhex("bb" * 32),
                        measurement,
                        generation=4,
                    )
                ],
            },
            json_responses={},
            socket_instance_identity=(6, 6, 6),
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

    first_engine = TEEEngine(settings)
    second_engine = TEEEngine(settings)

    assert (
        first_engine.get_prompt_inference_status(
            use_cached_recoverable_blocker=True
        ).prompt_probe_blocker
        == SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE
    )

    decision = second_engine.infer_risk_from_prompt("salary review", 0.65)

    assert decision.risk_level == RiskLevel.SENSITIVE
    assert any(cmd == protocol.CMD_INFER_RISK for cmd, _ in second_engine._client.send_calls)


def test_tee_engine_recoverable_probe_cache_expires_on_runtime_fingerprint_change(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("5e" * 32)
    measurement = bytes.fromhex("aa" * 32)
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
            probe_exception=TimeoutError("timed out"),
            socket_instance_identity=(7, 7, 7),
        ),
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
                        encoder_load_epoch=5,
                        head_load_epoch=4,
                    )
                ],
            },
            json_responses={},
            socket_instance_identity=(7, 7, 7),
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

    first_engine = TEEEngine(settings)
    second_engine = TEEEngine(settings)

    first_status = first_engine.get_prompt_inference_status(use_cached_recoverable_blocker=True)
    second_status = second_engine.get_prompt_inference_status(use_cached_recoverable_blocker=True)

    assert first_status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE
    assert second_status.prompt_probe_blocker is None
    assert first_engine._client is not None
    assert first_engine._client.closed is True
    assert second_engine._client is not None
    assert any(
        call == (protocol.CMD_INFER_RISK, _PROTOCOL_PROBE_PAYLOAD)
        for call in second_engine._client.send_calls
    )


def test_tee_engine_recoverable_probe_cache_expires_on_runtime_storage_truth_change(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("5c" * 32)
    measurement = bytes.fromhex("aa" * 32)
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
                        persisted_generation=4,
                        witness_generation=4,
                        encoder_load_epoch=3,
                        head_load_epoch=4,
                    )
                ],
            },
            json_responses={},
            probe_exception=TimeoutError("timed out"),
            socket_instance_identity=(8, 8, 8),
        ),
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
                        storage_state=2,
                        persisted_generation=4,
                        witness_generation=5,
                        encoder_load_epoch=3,
                        head_load_epoch=4,
                        storage_reason="sealed_missing",
                    )
                ],
            },
            json_responses={},
            socket_instance_identity=(8, 8, 8),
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

    first_engine = TEEEngine(settings)
    second_engine = TEEEngine(settings)

    first_status = first_engine.get_prompt_inference_status(use_cached_recoverable_blocker=True)
    second_status = second_engine.get_prompt_inference_status(use_cached_recoverable_blocker=True)

    assert first_status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE
    assert second_status.prompt_probe_blocker is None
    assert any(
        call == (protocol.CMD_INFER_RISK, _PROTOCOL_PROBE_PAYLOAD)
        for call in second_engine._client.send_calls
    )
