"""Split tests from legacy test_tee_engine module: test_reconnect_recovery.py."""

from __future__ import annotations

import pytest

from backend.app.core.config import Settings
from backend.app.core.execution_binding import (
    ExecutionInputOrigin,
)
from backend.app.core.types import RiskLevel
from backend.app.policy.tee_engine import TEEEngine
from backend.app.policy.tee_runtime import protocol
from backend.app.policy.tee_runtime.inference import (
    SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE,
    SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE,
    SECURE_INFERENCE_PROTOCOL_PROBE_TRANSPORT_MESSAGE,
    SECURE_INFERENCE_PROTOCOL_UNAVAILABLE_MESSAGE,
)
from backend.tests.support.tee_engine import (
    FakeClient,
    _build_attest_response,
    _build_infer_result_response,
    _build_infer_status_response,
    _patch_runtime_client,
    _write_attestation_public_key,
)


def test_tee_engine_marks_probe_timeout_as_recoverable_not_ready(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("2a" * 32)
    measurement = bytes.fromhex("aa" * 32)
    refreshed_measurement = bytes.fromhex("cc" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    first_client = FakeClient(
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
            ],
        },
        json_responses={},
        probe_exception=TimeoutError("timed out"),
    )
    second_client = FakeClient(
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
    )
    clients = [first_client, second_client]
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

    assert engine.supports_secure_inference() is True
    status = engine.get_prompt_inference_status()
    assert status.ready is True
    assert status.message == SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE
    assert status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE
    assert first_client.closed is True
    with pytest.raises(RuntimeError, match="protocol probe timed out"):
        engine.infer_risk_from_prompt("salary review", 0.65)
    assert engine._client is second_client
    assert engine.measurement == refreshed_measurement.hex()


def test_tee_engine_reconnects_after_probe_timeout_before_feature_infer(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("2e" * 32)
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
            probe_exception=TimeoutError("timed out"),
            socket_instance_identity=(5, 5, 5),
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
                        execution_binding_hash=bytes.fromhex("f1" * 32),
                        encoder_load_epoch=5,
                        head_load_epoch=6,
                    )
                ],
                protocol.CMD_REGISTER_SHARED_MEM: [bytes([protocol.STATUS_OK])],
                protocol.CMD_INFER_RISK: [
                    _build_infer_result_response(
                        1,
                        0.91,
                        bytes.fromhex("bb" * 32),
                        refreshed_measurement,
                        generation=7,
                        buffer_epoch=2,
                        execution_input_origin=2,
                        execution_runtime_binding_hash=bytes.fromhex("f1" * 32),
                        encoder_load_epoch=5,
                        head_load_epoch=6,
                    )
                ],
                protocol.CMD_RELEASE_SHARED_MEM: [bytes([protocol.STATUS_OK])],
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

    status = engine.get_prompt_inference_status()
    decision = engine.infer_risk_from_features((0.2, 0.8), 0.65)

    assert first_client is not None
    assert status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_PROBE_TIMEOUT_MESSAGE
    assert first_client.closed is True
    assert engine._client is not first_client
    assert engine.measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().attested_runtime is not None
    assert engine.get_attestation_report().attested_runtime.binding_hash == "ef" * 32
    assert engine._secure_inference_status.generation == 7
    assert engine._secure_inference_status.binding_hash == "ef" * 32
    assert engine._secure_inference_status.execution_binding_hash == "f1" * 32
    assert decision.execution_input_origin == ExecutionInputOrigin.SHARED_BUFFER
    assert [cmd for cmd, _ in engine._client.send_calls] == [
        protocol.CMD_ATTEST,
        protocol.CMD_INFER_STATUS,
        protocol.CMD_REGISTER_SHARED_MEM,
        protocol.CMD_INFER_RISK,
        protocol.CMD_RELEASE_SHARED_MEM,
    ]


def test_tee_engine_refreshes_attestation_truth_when_reconnecting_for_status(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("2c" * 32)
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

    assert first_client is not None
    first_client.close()

    status = engine.get_secure_inference_status()

    assert engine._client is not first_client
    assert status.ready is True
    assert status.generation == 7
    assert status.binding_hash == "ef" * 32
    assert engine.measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().attested_runtime is not None
    assert engine.get_attestation_report().attested_runtime.binding_hash == "ef" * 32
    assert [cmd for cmd, _ in engine._client.send_calls] == [
        protocol.CMD_ATTEST,
        protocol.CMD_INFER_STATUS,
    ]


def test_tee_engine_retries_reconnect_when_candidate_truth_refresh_fails(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("2f" * 32)
    measurement = bytes.fromhex("aa" * 32)
    refreshed_measurement = bytes.fromhex("cc" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    first_runtime = FakeClient(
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
    )
    failing_reconnect = FakeClient(
        send_responses={
            protocol.CMD_ATTEST: [b""],
        },
        json_responses={},
    )
    recovered_runtime = FakeClient(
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
            protocol.CMD_CLASSIFY: [bytes([protocol.STATUS_OK, 1, 1, 1, 0, 4]) + b"pii!"],
        },
        json_responses={},
    )
    clients = [first_runtime, failing_reconnect, recovered_runtime]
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
    assert first_client is not None
    first_client.close()

    status = engine.get_secure_inference_status()

    assert status.ready is True
    assert status.generation == 7
    assert status.binding_hash == "ef" * 32
    assert failing_reconnect.closed is True
    assert engine._client is not first_client
    assert engine.measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().attested_runtime is not None
    assert engine.get_attestation_report().attested_runtime.binding_hash == "ef" * 32
    assert engine._secure_inference_status.generation == 7
    assert engine._secure_inference_status.binding_hash == "ef" * 32


def test_tee_engine_retries_reconnect_when_connect_client_fails(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("3f" * 32)
    measurement = bytes.fromhex("aa" * 32)
    refreshed_measurement = bytes.fromhex("cc" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    first_runtime = FakeClient(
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
    )
    recovered_runtime = FakeClient(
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
    )
    connect_candidates: list[FakeClient | OSError] = [
        first_runtime,
        OSError("socket unavailable"),
        recovered_runtime,
    ]

    def _build_client(*args, **kwargs):
        candidate = connect_candidates.pop(0)
        if isinstance(candidate, OSError):
            raise candidate
        return candidate

    monkeypatch.setattr(
        "backend.app.policy.tee_engine.TASocketClient",
        _build_client,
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
    assert first_client is not None
    first_client.close()

    status = engine.get_secure_inference_status()

    assert status.ready is True
    assert status.generation == 7
    assert status.binding_hash == "ef" * 32
    assert engine._client is recovered_runtime
    assert engine.measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().measurement == refreshed_measurement.hex()
    assert connect_candidates == []


def test_tee_engine_closes_bad_connection_after_base_status_refresh_failure(
    monkeypatch,
    tmp_path,
) -> None:
    class BaseStatusRefreshFailureClient(FakeClient):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            self._infer_status_calls = 0

        def send_recv(self, cmd: int, payload: bytes) -> bytes:
            if cmd == protocol.CMD_INFER_STATUS:
                self._infer_status_calls += 1
                if self._infer_status_calls == 2:
                    raise OSError("connection reset")
            return super().send_recv(cmd, payload)

    nonce = bytes.fromhex("2b" * 32)
    measurement = bytes.fromhex("aa" * 32)
    refreshed_measurement = bytes.fromhex("cc" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    first_client = BaseStatusRefreshFailureClient(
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
        socket_instance_identity=(8, 8, 8),
    )
    second_client = FakeClient(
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
            protocol.CMD_CLASSIFY: [bytes([protocol.STATUS_OK, 1, 1, 1, 0, 4]) + b"pii!"],
        },
        json_responses={},
    )
    clients = [first_client, second_client]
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

    status = engine.get_secure_inference_status()
    classification = engine.classify("contact me")

    assert status.ready is False
    assert status.message == SECURE_INFERENCE_PROTOCOL_UNAVAILABLE_MESSAGE
    assert first_client.closed is True
    assert engine._client is second_client
    assert engine.measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().attested_runtime is not None
    assert engine.get_attestation_report().attested_runtime.binding_hash == "ef" * 32
    assert engine._secure_inference_status.generation == 7
    assert engine._secure_inference_status.binding_hash == "ef" * 32
    assert classification.risk_level == RiskLevel.SENSITIVE
    assert second_client.send_calls == [
        (protocol.CMD_ATTEST, nonce),
        (protocol.CMD_INFER_STATUS, b""),
        (protocol.CMD_CLASSIFY, bytes([0]) + b"contact me"),
    ]


def test_tee_engine_discards_closed_reconnect_candidate_after_status_refresh_failure(
    monkeypatch,
    tmp_path,
) -> None:
    class ReconnectStatusRefreshFailureClient(FakeClient):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            self._infer_status_calls = 0

        def send_recv(self, cmd: int, payload: bytes) -> bytes:
            if cmd == protocol.CMD_INFER_STATUS:
                self._infer_status_calls += 1
                if self._infer_status_calls == 1:
                    raise OSError("connection reset")
            return super().send_recv(cmd, payload)

    nonce = bytes.fromhex("2c" * 32)
    measurement = bytes.fromhex("aa" * 32)
    refreshed_measurement = bytes.fromhex("cc" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    first_runtime = FakeClient(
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
    )
    failing_reconnect = ReconnectStatusRefreshFailureClient(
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
    )
    recovered_runtime = FakeClient(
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
    )
    clients = [first_runtime, failing_reconnect, recovered_runtime]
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
    assert first_client is not None
    first_client.close()

    status = engine.get_secure_inference_status()

    assert status.ready is True
    assert status.generation == 7
    assert status.binding_hash == "ef" * 32
    assert failing_reconnect.closed is True
    assert engine._client is recovered_runtime
    assert engine.measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().attested_runtime is not None
    assert engine.get_attestation_report().attested_runtime.binding_hash == "ef" * 32


def test_tee_engine_marks_probe_transport_runtime_error_as_recoverable_not_ready(
    monkeypatch,
    tmp_path,
) -> None:
    nonce = bytes.fromhex("2d" * 32)
    measurement = bytes.fromhex("aa" * 32)
    refreshed_measurement = bytes.fromhex("cc" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    first_client = FakeClient(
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
        },
        json_responses={},
        probe_exception=RuntimeError("TA connection closed unexpectedly"),
    )
    second_client = FakeClient(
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
        probe_exception=RuntimeError("TA connection closed unexpectedly"),
    )
    clients = [first_client, second_client]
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

    assert engine.supports_secure_inference() is True
    status = engine.get_prompt_inference_status()
    assert status.ready is True
    assert status.message == SECURE_INFERENCE_PROTOCOL_PROBE_TRANSPORT_MESSAGE
    assert status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_PROBE_TRANSPORT_MESSAGE
    assert first_client.closed is True
    with pytest.raises(RuntimeError, match="protocol probe transport error"):
        engine.infer_risk_from_prompt("salary review", 0.65)
    assert engine._client is second_client
    assert engine.measurement == refreshed_measurement.hex()


def test_tee_engine_marks_post_probe_status_refresh_timeout_as_recoverable_not_ready(
    monkeypatch,
    tmp_path,
) -> None:
    class PostProbeRefreshTimeoutClient(FakeClient):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            self._infer_status_calls = 0

        def send_recv(self, cmd: int, payload: bytes) -> bytes:
            if cmd == protocol.CMD_INFER_STATUS:
                self._infer_status_calls += 1
                if self._infer_status_calls == 3:
                    raise TimeoutError("timed out")
            return super().send_recv(cmd, payload)

    nonce = bytes.fromhex("2f" * 32)
    measurement = bytes.fromhex("aa" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    fake_client = PostProbeRefreshTimeoutClient(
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
    )
    _patch_runtime_client(monkeypatch, fake_client, nonce)

    settings = Settings(
        policy_engine="tee",
        ta_attestation_public_key_path=str(key_path),
        ta_require_attestation_verification=True,
    )
    engine = TEEEngine(settings)

    status = engine.get_prompt_inference_status()

    assert status.ready is False
    assert status.message == SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE
    assert status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE
    assert fake_client.closed is True
    assert engine._secure_inference_status.ready is False
    assert engine._secure_inference_status.message is None
    assert engine._secure_inference_status.prompt_probe_blocker is None


def test_tee_engine_closes_bad_connection_after_probe_status_error_refresh_failure(
    monkeypatch,
    tmp_path,
) -> None:
    class StatusErrorRefreshFailureClient(FakeClient):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            self._infer_status_calls = 0

        def send_recv(self, cmd: int, payload: bytes) -> bytes:
            if cmd == protocol.CMD_INFER_STATUS:
                self._infer_status_calls += 1
                if self._infer_status_calls == 3:
                    raise OSError("connection reset")
            return super().send_recv(cmd, payload)

    nonce = bytes.fromhex("2a" * 32)
    measurement = bytes.fromhex("aa" * 32)
    refreshed_measurement = bytes.fromhex("cc" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    first_client = StatusErrorRefreshFailureClient(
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
            protocol.CMD_INFER_RISK: [bytes([0x01])],
        },
        json_responses={},
        socket_instance_identity=(9, 9, 9),
    )
    second_client = FakeClient(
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
            protocol.CMD_CLASSIFY: [bytes([protocol.STATUS_OK, 1, 1, 1, 0, 4]) + b"pii!"],
        },
        json_responses={},
    )
    clients = [first_client, second_client]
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

    status = engine.get_prompt_inference_status()
    classification = engine.classify("contact me")

    assert status.ready is False
    assert status.message == SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE
    assert status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE
    assert first_client.closed is True
    assert engine._client is second_client
    assert engine.measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().attested_runtime is not None
    assert engine.get_attestation_report().attested_runtime.binding_hash == "ef" * 32
    assert classification.risk_level == RiskLevel.SENSITIVE
    assert second_client.send_calls == [
        (protocol.CMD_ATTEST, nonce),
        (protocol.CMD_INFER_STATUS, b""),
        (protocol.CMD_CLASSIFY, bytes([0]) + b"contact me"),
    ]


def test_tee_engine_closes_bad_connection_after_probe_status_error_refresh_timeout(
    monkeypatch,
    tmp_path,
) -> None:
    class StatusErrorRefreshTimeoutClient(FakeClient):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            self._infer_status_calls = 0

        def send_recv(self, cmd: int, payload: bytes) -> bytes:
            if cmd == protocol.CMD_INFER_STATUS:
                self._infer_status_calls += 1
                if self._infer_status_calls == 3:
                    raise TimeoutError("timed out")
            return super().send_recv(cmd, payload)

    nonce = bytes.fromhex("29" * 32)
    measurement = bytes.fromhex("aa" * 32)
    refreshed_measurement = bytes.fromhex("cc" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    first_client = StatusErrorRefreshTimeoutClient(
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
            protocol.CMD_INFER_RISK: [bytes([0x01])],
        },
        json_responses={},
        socket_instance_identity=(10, 10, 10),
    )
    second_client = FakeClient(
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
            protocol.CMD_CLASSIFY: [bytes([protocol.STATUS_OK, 1, 1, 1, 0, 4]) + b"pii!"],
        },
        json_responses={},
    )
    clients = [first_client, second_client]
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

    status = engine.get_prompt_inference_status()
    classification = engine.classify("contact me")

    assert status.ready is False
    assert status.message == SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE
    assert status.prompt_probe_blocker == SECURE_INFERENCE_PROTOCOL_PROBE_FAILED_MESSAGE
    assert first_client.closed is True
    assert engine._client is second_client
    assert engine.measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().attested_runtime is not None
    assert engine.get_attestation_report().attested_runtime.binding_hash == "ef" * 32
    assert classification.risk_level == RiskLevel.SENSITIVE
    assert second_client.send_calls == [
        (protocol.CMD_ATTEST, nonce),
        (protocol.CMD_INFER_STATUS, b""),
        (protocol.CMD_CLASSIFY, bytes([0]) + b"contact me"),
    ]


def test_tee_engine_reconnects_after_classify_transport_failure(
    monkeypatch,
    tmp_path,
) -> None:
    class ClosingClassifyFailureClient(FakeClient):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            self._classify_calls = 0

        def send_recv(self, cmd: int, payload: bytes) -> bytes:
            if cmd == protocol.CMD_CLASSIFY:
                self._classify_calls += 1
                if self._classify_calls == 1:
                    self.close()
                    raise OSError("connection reset")
            return super().send_recv(cmd, payload)

    nonce = bytes.fromhex("3a" * 32)
    measurement = bytes.fromhex("aa" * 32)
    refreshed_measurement = bytes.fromhex("cc" * 32)
    key_path = tmp_path / "attest_public.pem"
    _write_attestation_public_key(key_path)
    first_client = ClosingClassifyFailureClient(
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
            protocol.CMD_CLASSIFY: [bytes([protocol.STATUS_OK, 1, 1, 1, 0, 4]) + b"pii!"],
        },
        json_responses={},
    )
    second_client = FakeClient(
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
            protocol.CMD_CLASSIFY: [bytes([protocol.STATUS_OK, 1, 1, 1, 0, 4]) + b"pii!"],
        },
        json_responses={},
    )
    clients = [first_client, second_client]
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

    with pytest.raises(OSError, match="connection reset"):
        engine.classify("contact me")

    classification = engine.classify("contact me")

    assert first_client.closed is True
    assert engine._client is second_client
    assert engine.measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().measurement == refreshed_measurement.hex()
    assert engine.get_attestation_report().attested_runtime is not None
    assert engine.get_attestation_report().attested_runtime.binding_hash == "ef" * 32
    assert engine._secure_inference_status.generation == 7
    assert engine._secure_inference_status.binding_hash == "ef" * 32
    assert classification.risk_level == RiskLevel.SENSITIVE
    assert second_client.send_calls == [
        (protocol.CMD_ATTEST, nonce),
        (protocol.CMD_INFER_STATUS, b""),
        (protocol.CMD_CLASSIFY, bytes([0]) + b"contact me"),
    ]
