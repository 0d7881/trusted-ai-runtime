"""Tests for runtime evidence status shaping."""

from backend.app.core.config import Settings
from backend.app.core.types import AttestationState, EndpointTrustLevel
from backend.app.policy.engine import (
    AttestationReport,
    AttestedRuntimeSnapshot,
    ComponentStatus,
    SecureInferenceStatus,
)
from backend.app.service import runtime_status


class _FakeEngine:
    def get_attestation_report(self) -> AttestationReport:
        return AttestationReport(
            state=AttestationState.VERIFIED,
            measurement="aa" * 32,
            evidence_type="ed25519-local-quote",
            message="verified",
            attested_runtime=AttestedRuntimeSnapshot(
                generation=7,
                binding_hash="de" * 32,
                storage_state="ready",
                storage_reason="none",
                persisted_generation=7,
                witness_generation=7,
            ),
        )

    def get_secure_inference_status(self) -> SecureInferenceStatus:
        return SecureInferenceStatus(
            ready=True,
            feature_dim=16,
            hidden_dim=12,
            output_dim=2,
            measurement="bb" * 32,
            encoder_measurement="cc" * 32,
            head_measurement="bb" * 32,
            generation=7,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
            persisted_generation=7,
            witness_generation=7,
            attested=AttestedRuntimeSnapshot(
                generation=7,
                binding_hash="de" * 32,
                storage_state="ready",
                storage_reason="none",
                persisted_generation=7,
                witness_generation=7,
            ),
            attested_consistent=True,
        )

    def get_prompt_inference_status(
        self,
        *,
        use_cached_recoverable_blocker: bool = False,
    ) -> SecureInferenceStatus:
        del use_cached_recoverable_blocker
        return self.get_secure_inference_status()

    def get_component_status(self) -> tuple[ComponentStatus, ...]:
        return (
            ComponentStatus(
                id=1,
                name="risk_encoder",
                state="ready",
                measurement="cc" * 32,
                load_epoch=3,
            ),
            ComponentStatus(
                id=2,
                name="risk_head",
                state="ready",
                measurement="bb" * 32,
                load_epoch=4,
            ),
        )


class _RefreshingFakeEngine:
    def __init__(self) -> None:
        self._report = AttestationReport(
            state=AttestationState.VERIFIED,
            measurement="aa" * 32,
            evidence_type="ed25519-local-quote",
            message="verified",
            attested_runtime=AttestedRuntimeSnapshot(
                generation=7,
                binding_hash="de" * 32,
                storage_state="ready",
                storage_reason="none",
                persisted_generation=7,
                witness_generation=7,
            ),
        )

    def get_attestation_report(self) -> AttestationReport:
        return self._report

    def get_secure_inference_status(self) -> SecureInferenceStatus:
        self._report = AttestationReport(
            state=AttestationState.FAILED,
            measurement="bb" * 32,
            evidence_type="ed25519-local-quote",
            message=(
                "Attested runtime snapshot does not match live secure runtime status (binding_hash)"
            ),
            attested_runtime=AttestedRuntimeSnapshot(
                generation=8,
                binding_hash="ef" * 32,
                storage_state="ready",
                storage_reason="none",
                persisted_generation=8,
                witness_generation=8,
            ),
        )
        return SecureInferenceStatus(
            ready=True,
            generation=8,
            binding_hash="ff" * 32,
            storage_state="ready",
            storage_reason="none",
            attested=AttestedRuntimeSnapshot(
                generation=8,
                binding_hash="ef" * 32,
                storage_state="ready",
                storage_reason="none",
                persisted_generation=8,
                witness_generation=8,
            ),
            attested_consistent=False,
            attested_consistency_reason=(
                "Attested runtime snapshot does not match live secure runtime status (binding_hash)"
            ),
        )

    def get_prompt_inference_status(
        self,
        *,
        use_cached_recoverable_blocker: bool = False,
    ) -> SecureInferenceStatus:
        del use_cached_recoverable_blocker
        return self.get_secure_inference_status()

    def get_component_status(self) -> tuple[ComponentStatus, ...]:
        return ()


class _FallbackAttestedRuntimeEngine:
    def __init__(self) -> None:
        self._report = AttestationReport(
            state=AttestationState.VERIFIED,
            measurement="aa" * 32,
            evidence_type="ed25519-local-quote",
            message="verified",
            attested_runtime=AttestedRuntimeSnapshot(
                generation=9,
                binding_hash="ef" * 32,
                storage_state="ready",
                storage_reason="none",
                persisted_generation=9,
                witness_generation=9,
            ),
        )

    def get_attestation_report(self) -> AttestationReport:
        return self._report

    def get_secure_inference_status(self) -> SecureInferenceStatus:
        return SecureInferenceStatus(
            ready=True,
            generation=9,
            binding_hash="ef" * 32,
            storage_state="ready",
            storage_reason="none",
            attested=None,
            attested_consistent=True,
        )

    def get_prompt_inference_status(
        self,
        *,
        use_cached_recoverable_blocker: bool = False,
    ) -> SecureInferenceStatus:
        del use_cached_recoverable_blocker
        return self.get_secure_inference_status()

    def get_component_status(self) -> tuple[ComponentStatus, ...]:
        return ()


class _UnavailableRuntimeEngine:
    def get_attestation_report(self) -> AttestationReport:
        raise RuntimeError("mock TA socket is unavailable")

    def get_secure_inference_status(self) -> SecureInferenceStatus:
        raise RuntimeError("mock TA socket is unavailable")

    def get_prompt_inference_status(
        self,
        *,
        use_cached_recoverable_blocker: bool = False,
    ) -> SecureInferenceStatus:
        del use_cached_recoverable_blocker
        raise RuntimeError("mock TA socket is unavailable")

    def get_component_status(self) -> tuple[ComponentStatus, ...]:
        return ()


class _PromptBlockedValidationEngine:
    def get_attestation_report(self) -> AttestationReport:
        return AttestationReport(
            state=AttestationState.VERIFIED,
            measurement="aa" * 32,
            evidence_type="ed25519-local-quote",
            message="verified",
            attested_runtime=AttestedRuntimeSnapshot(
                generation=7,
                binding_hash="de" * 32,
                storage_state="ready",
                storage_reason="none",
                persisted_generation=7,
                witness_generation=7,
            ),
        )

    def get_secure_inference_status(self) -> SecureInferenceStatus:
        return SecureInferenceStatus(
            ready=True,
            feature_dim=16,
            hidden_dim=12,
            output_dim=2,
            measurement="bb" * 32,
            encoder_measurement="cc" * 32,
            head_measurement="bb" * 32,
            generation=7,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
            persisted_generation=7,
            witness_generation=7,
            attested=AttestedRuntimeSnapshot(
                generation=7,
                binding_hash="de" * 32,
                storage_state="ready",
                storage_reason="none",
                persisted_generation=7,
                witness_generation=7,
            ),
            attested_consistent=True,
        )

    def get_prompt_inference_status(
        self,
        *,
        use_cached_recoverable_blocker: bool = False,
    ) -> SecureInferenceStatus:
        del use_cached_recoverable_blocker
        return SecureInferenceStatus(
            ready=True,
            feature_dim=16,
            hidden_dim=12,
            output_dim=2,
            measurement="bb" * 32,
            encoder_measurement="cc" * 32,
            head_measurement="bb" * 32,
            generation=7,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
            persisted_generation=7,
            witness_generation=7,
            message="Secure inference protocol is incompatible with the active TA runtime",
            prompt_probe_blocker=(
                "Secure inference protocol is incompatible with the active TA runtime"
            ),
            attested=AttestedRuntimeSnapshot(
                generation=7,
                binding_hash="de" * 32,
                storage_state="ready",
                storage_reason="none",
                persisted_generation=7,
                witness_generation=7,
            ),
            attested_consistent=True,
        )

    def get_component_status(self) -> tuple[ComponentStatus, ...]:
        return ()


def test_get_component_status_omits_component_generation(monkeypatch) -> None:
    monkeypatch.setattr(
        "backend.app.service.runtime_status.get_engine",
        lambda settings: _FakeEngine(),
    )

    data = runtime_status.get_component_status(Settings(policy_engine="tee"))

    assert data["runtime_generation"] == 7
    assert data["storage"]["state"] == "ready"
    assert data["storage"]["persisted_generation"] == 7
    assert len(data["components"]) == 2
    first = data["components"][0]
    assert first["name"] == "risk_encoder"
    assert first["load_epoch"] == 3
    assert "generation" not in first


def test_get_attestation_status_reports_component_load_epoch(monkeypatch) -> None:
    monkeypatch.setattr(
        "backend.app.service.runtime_status.get_engine",
        lambda settings: _FakeEngine(),
    )

    data = runtime_status.get_attestation_status(Settings(policy_engine="tee"))

    secure_runtime = data["secure_runtime"]
    assert secure_runtime["generation"] == 7
    assert secure_runtime["binding_hash"] == "de" * 32
    assert secure_runtime["storage"]["reason"] == "none"
    assert secure_runtime["storage"]["persisted_generation"] == 7
    assert secure_runtime["storage"]["witness_generation"] == 7
    assert secure_runtime["attested"]["binding_hash"] == "de" * 32
    assert secure_runtime["attested"]["storage_state"] == "ready"
    assert secure_runtime["attested_consistent"] is True
    assert secure_runtime["attested_consistency_reason"] is None
    encoder = secure_runtime["components"]["risk_encoder"]
    head = secure_runtime["components"]["risk_head"]
    assert encoder["load_epoch"] == 3
    assert head["load_epoch"] == 4
    assert "generation" not in encoder
    assert "generation" not in head


def test_get_attestation_status_reads_refreshed_report_after_runtime_refresh(monkeypatch) -> None:
    monkeypatch.setattr(
        "backend.app.service.runtime_status.get_engine",
        lambda settings: _RefreshingFakeEngine(),
    )

    data = runtime_status.get_attestation_status(Settings(policy_engine="tee"))

    assert data["attestation_state"] == AttestationState.FAILED
    assert data["measurement"] == "bb" * 32
    assert data["message"] == (
        "Attested runtime snapshot does not match live secure runtime status (binding_hash)"
    )
    assert data["secure_runtime"]["attested_consistent"] is False
    assert data["secure_runtime"]["attested"]["binding_hash"] == "ef" * 32


def test_get_attestation_status_falls_back_to_report_attested_runtime(monkeypatch) -> None:
    monkeypatch.setattr(
        "backend.app.service.runtime_status.get_engine",
        lambda settings: _FallbackAttestedRuntimeEngine(),
    )

    data = runtime_status.get_attestation_status(Settings(policy_engine="tee"))

    assert data["secure_runtime"]["attested"]["binding_hash"] == "ef" * 32
    assert data["secure_runtime"]["attested"]["generation"] == 9


def test_get_validation_runtime_status_reports_canonical_ready(monkeypatch) -> None:
    monkeypatch.setattr(
        "backend.app.service.runtime_status.get_engine",
        lambda settings: _FakeEngine(),
    )

    data = runtime_status.get_validation_runtime_status(
        Settings(
            policy_engine="tee",
            endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
            require_trusted_confirmation=True,
            enable_secure_inference_classifier=True,
            ta_require_attestation_verification=True,
        )
    )

    assert data["engine"] == "tee"
    assert data["endpoint_trust_level"] == EndpointTrustLevel.PUBLIC_CLOUD
    assert data["attestation_state"] == AttestationState.VERIFIED
    assert data["secure_runtime_ready"] is True
    assert data["storage_state"] == "ready"
    assert data["canonical_validation_blockers"] == []
    assert data["canonical_validation_ready"] is True


def test_get_validation_runtime_status_reports_config_blockers(monkeypatch) -> None:
    monkeypatch.setattr(
        "backend.app.service.runtime_status.get_engine",
        lambda settings: _FakeEngine(),
    )

    data = runtime_status.get_validation_runtime_status(
        Settings(
            policy_engine="python",
            endpoint_trust_level=EndpointTrustLevel.LOCAL,
            require_trusted_confirmation=False,
            enable_secure_inference_classifier=False,
        )
    )

    assert data["canonical_validation_ready"] is False
    assert "policy_engine must be tee" in data["canonical_validation_blockers"]
    assert "endpoint_trust_level must be public_cloud" in data["canonical_validation_blockers"]
    assert "require_trusted_confirmation must be true" in data["canonical_validation_blockers"]
    assert (
        "enable_secure_inference_classifier must be true" in data["canonical_validation_blockers"]
    )


def test_get_validation_runtime_status_reports_runtime_blockers(monkeypatch) -> None:
    monkeypatch.setattr(
        "backend.app.service.runtime_status.get_engine",
        lambda settings: _RefreshingFakeEngine(),
    )

    data = runtime_status.get_validation_runtime_status(
        Settings(
            policy_engine="tee",
            endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
            require_trusted_confirmation=True,
            enable_secure_inference_classifier=True,
            ta_require_attestation_verification=True,
        )
    )

    assert data["canonical_validation_ready"] is False
    assert data["attestation_state"] == AttestationState.FAILED
    assert "attestation_state must be verified" in data["canonical_validation_blockers"]


def test_get_validation_runtime_status_reports_unavailable_runtime_as_blockers(
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "backend.app.service.runtime_status.get_engine",
        lambda settings: _UnavailableRuntimeEngine(),
    )

    data = runtime_status.get_validation_runtime_status(
        Settings(
            policy_engine="tee",
            endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
            require_trusted_confirmation=True,
            enable_secure_inference_classifier=True,
            ta_require_attestation_verification=True,
        )
    )

    assert data["canonical_validation_ready"] is False
    assert data["attestation_state"] == AttestationState.NOT_APPLICABLE
    assert data["secure_runtime_ready"] is False
    assert data["storage_state"] is None
    assert (
        "secure runtime status unavailable: mock TA socket is unavailable"
        in data["canonical_validation_blockers"]
    )
    assert "attestation_state must be verified" in data["canonical_validation_blockers"]
    assert "secure_runtime.ready must be true" in data["canonical_validation_blockers"]
    assert "secure_runtime.storage.state must be ready" in data["canonical_validation_blockers"]


def test_get_validation_runtime_status_reports_protocol_mismatch_as_terminal_blocker(
    monkeypatch,
) -> None:
    monkeypatch.setattr(
        "backend.app.service.runtime_status.get_engine",
        lambda settings: _PromptBlockedValidationEngine(),
    )

    data = runtime_status.get_validation_runtime_status(
        Settings(
            policy_engine="tee",
            endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
            require_trusted_confirmation=True,
            enable_secure_inference_classifier=True,
            ta_require_attestation_verification=True,
        )
    )

    assert data["canonical_validation_ready"] is False
    assert data["attestation_state"] == AttestationState.VERIFIED
    assert data["secure_runtime_ready"] is False
    assert data["storage_state"] == "ready"
    assert data["canonical_validation_blockers"] == [
        "secure_runtime.ready must be true",
        "Secure inference protocol is incompatible with the active TA runtime",
    ]


def test_get_attestation_status_ignores_prompt_probe_blocker_surface(monkeypatch) -> None:
    monkeypatch.setattr(
        "backend.app.service.runtime_status.get_engine",
        lambda settings: _PromptBlockedValidationEngine(),
    )

    data = runtime_status.get_attestation_status(Settings(policy_engine="tee"))

    assert data["secure_runtime"]["ready"] is True
    assert data["secure_runtime"]["message"] is None
