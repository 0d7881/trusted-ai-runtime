"""Focused tests for runtime defaults and configuration parsing."""

import pytest

from backend.app.core.config import DEFAULT_TA_SOCKET_PATH, Settings
from backend.app.core.types import AttestationState
from backend.app.policy.engine import PythonEngine
from backend.app.policy.redactor import find_sensitive_values


class TestSettingsParsing:
    def test_cors_origins_accepts_json_array_string(self) -> None:
        settings = Settings(cors_origins='["http://a","http://b"]')
        assert settings.cors_origins == ["http://a", "http://b"]

    def test_cors_origins_accepts_comma_separated_string(self) -> None:
        settings = Settings(cors_origins="http://a, http://b")
        assert settings.cors_origins == ["http://a", "http://b"]

    def test_ta_attestation_public_key_defaults_to_ta_verifier_dir(self, tmp_path) -> None:
        verifier_dir = tmp_path / "verifier"

        settings = Settings(ta_verifier_dir=str(verifier_dir))

        assert settings.ta_attestation_public_key_path == str(verifier_dir / "attest_public.pem")

    def test_explicit_ta_attestation_public_key_path_overrides_verifier_dir(self, tmp_path) -> None:
        verifier_dir = tmp_path / "verifier"
        explicit_key_path = tmp_path / "custom" / "attest_public.pem"

        settings = Settings(
            ta_verifier_dir=str(verifier_dir),
            ta_attestation_public_key_path=str(explicit_key_path),
        )

        assert settings.ta_attestation_public_key_path == str(explicit_key_path)

    def test_blank_ta_verifier_dir_falls_back_to_default_verifier_material(self) -> None:
        settings = Settings(ta_verifier_dir="")

        assert settings.ta_verifier_dir == "secure_engine/verifier"
        assert settings.ta_attestation_public_key_path == "secure_engine/verifier/attest_public.pem"

    def test_blank_ta_socket_path_falls_back_to_default_socket(self) -> None:
        settings = Settings(ta_socket_path="")

        assert settings.ta_socket_path == DEFAULT_TA_SOCKET_PATH

    def test_wrapped_ta_socket_path_is_trimmed(self, tmp_path) -> None:
        socket_path = tmp_path / "custom-ta.sock"
        settings = Settings(ta_socket_path=f" {socket_path} ")

        assert settings.ta_socket_path == str(socket_path)

    def test_whitespace_ta_verifier_dir_falls_back_to_default_verifier_material(self) -> None:
        settings = Settings(ta_verifier_dir="   ")

        assert settings.ta_verifier_dir == "secure_engine/verifier"
        assert settings.ta_attestation_public_key_path == "secure_engine/verifier/attest_public.pem"

    def test_whitespace_ta_socket_path_falls_back_to_default_socket(self) -> None:
        settings = Settings(ta_socket_path="   ")

        assert settings.ta_socket_path == DEFAULT_TA_SOCKET_PATH

    def test_wrapped_ta_verifier_dir_is_trimmed(self, tmp_path) -> None:
        verifier_dir = tmp_path / "verifier"

        settings = Settings(ta_verifier_dir=f" {verifier_dir} ")

        assert settings.ta_verifier_dir == str(verifier_dir)
        assert settings.ta_attestation_public_key_path == str(verifier_dir / "attest_public.pem")

    def test_blank_verifier_and_key_path_fall_back_to_default_verifier_material(self) -> None:
        settings = Settings(ta_verifier_dir="", ta_attestation_public_key_path="   ")

        assert settings.ta_verifier_dir == "secure_engine/verifier"
        assert settings.ta_attestation_public_key_path == "secure_engine/verifier/attest_public.pem"

    def test_wrapped_ta_attestation_public_key_path_is_trimmed(self, tmp_path) -> None:
        verifier_dir = tmp_path / "verifier"
        key_path = tmp_path / "custom" / "attest_public.pem"

        settings = Settings(
            ta_verifier_dir=f" {verifier_dir} ",
            ta_attestation_public_key_path=f" {key_path} ",
        )

        assert settings.ta_verifier_dir == str(verifier_dir)
        assert settings.ta_attestation_public_key_path == str(key_path)

    def test_confirmation_target_rejects_overbudget_value(self) -> None:
        with pytest.raises(ValueError, match="confirmation_target"):
            Settings(confirmation_target="t" * 64)


class TestPythonEngineDefaults:
    def test_default_runtime_capabilities_are_explicit(self) -> None:
        engine = PythonEngine()

        assert engine.sign_audit('{"test": true}') is None
        assert engine.supports_trusted_confirmation() is False
        assert (
            engine.verify_confirmation_token(
                "sid",
                "cap",
                "digest",
                "summary",
                "ab" * 32,
                "de" * 32,
                "token",
            )
            is False
        )

        report = engine.get_attestation_report()
        assert report.state == AttestationState.NOT_APPLICABLE
        assert report.message == "Attestation only available with tee engine"

        assert engine.supports_secure_inference() is False
        secure_status = engine.get_secure_inference_status()
        assert secure_status.ready is False
        assert secure_status.message == "Secure inference only available with tee engine"

        assert engine.get_component_status() == ()

    def test_unsupported_runtime_operations_raise_clear_errors(self) -> None:
        engine = PythonEngine()

        with pytest.raises(RuntimeError, match="Trusted confirmation is not supported"):
            engine.open_confirmation_session("req-1", "llm.generate", ("confirm",))

        with pytest.raises(RuntimeError, match="Trusted confirmation is not supported"):
            engine.issue_confirmation_token("sid", "cap", "digest", "summary", "ab" * 32, "de" * 32)

        with pytest.raises(RuntimeError, match="Secure inference is not supported"):
            engine.infer_risk_from_features((0.1, 0.2), 0.5)

        with pytest.raises(RuntimeError, match="Measurement log only available"):
            engine.get_measurement_log()

        with pytest.raises(RuntimeError, match="Sealed storage is not supported"):
            engine.seal(b"test")

        with pytest.raises(RuntimeError, match="Sealed storage is not supported"):
            engine.unseal(b"blob")

        with pytest.raises(RuntimeError, match="Artifact provisioning is not supported"):
            engine.provision_artifact("test", b"data")

        with pytest.raises(RuntimeError, match="Artifact revocation is not supported"):
            engine.revoke_artifact(1)


class TestFindSensitiveValues:
    def test_empty_text_returns_empty_list(self) -> None:
        assert find_sensitive_values("") == []

    def test_unique_matches_preserve_first_seen_order(self) -> None:
        values = find_sensitive_values("联系 a@test.com 或再次发送到 a@test.com, 电话 13812345678")
        assert values == ["a@test.com", "13812345678"]
