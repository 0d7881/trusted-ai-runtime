"""Runtime-truth and secure-inference mixin for ``TEEEngine``."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from typing import TYPE_CHECKING

from backend.app.core.types import AttestationState
from backend.app.policy.engine import (
    AttestationReport,
    ComponentStatus,
    ConfirmationRuntimeEvidence,
    MeasurementChain,
    SecureInferenceDecision,
    SecureInferenceStatus,
    attested_runtime_consistency_reason,
    merge_attested_runtime_snapshot,
)
from backend.app.policy.tee_runtime.attestation import verify_attestation
from backend.app.policy.tee_runtime.evidence import get_component_status, get_measurement_log
from backend.app.policy.tee_runtime.inference import (
    infer_risk_from_features,
    infer_risk_from_prompt,
    refresh_prompt_inference_status,
    refresh_secure_inference_status,
    secure_inference_probe_fingerprint,
)
from backend.app.policy.tee_runtime.transport import TASocketClient

if TYPE_CHECKING:
    from backend.app.core.config import Settings
    from backend.app.policy.engine import ConfirmationSession


class TEEEngineRuntimeMixin:
    _settings: Settings
    _client_factory: Callable[[str, float], TASocketClient]
    _client: TASocketClient | None
    _measurement: str | None
    _attestation_report: AttestationReport
    _secure_inference_supported: bool
    _secure_inference_status: SecureInferenceStatus

    def _merge_attested_runtime(
        self,
        attestation_report: AttestationReport,
        status: SecureInferenceStatus,
    ) -> tuple[AttestationReport, SecureInferenceStatus]:
        snapshot = attestation_report.attested_runtime
        reason = attested_runtime_consistency_reason(snapshot, status)
        consistent = None if snapshot is None else reason is None
        if (
            consistent is False
            and self._settings.ta_require_attestation_verification
            and attestation_report.state == AttestationState.VERIFIED
        ):
            attestation_report = replace(
                attestation_report,
                state=AttestationState.FAILED,
                message=reason,
            )
        return attestation_report, merge_attested_runtime_snapshot(status, snapshot)

    def _read_runtime_views_for_client(
        self,
        client: TASocketClient,
        attestation_report: AttestationReport,
    ) -> tuple[bool, AttestationReport, SecureInferenceStatus]:
        supported, secure_inference_status = refresh_secure_inference_status(client)
        attestation_report, secure_inference_status = self._merge_attested_runtime(
            attestation_report,
            secure_inference_status,
        )
        return supported, attestation_report, secure_inference_status

    def _read_client_truth(
        self,
        client: TASocketClient,
    ) -> tuple[str, AttestationReport, bool, SecureInferenceStatus]:
        measurement, attestation_report = verify_attestation(client, self._settings)
        (
            supported,
            attestation_report,
            secure_inference_status,
        ) = self._read_runtime_views_for_client(client, attestation_report)
        return measurement, attestation_report, supported, secure_inference_status

    def _publish_client_truth(
        self,
        measurement: str,
        attestation_report: AttestationReport,
        secure_inference_supported: bool,
        secure_inference_status: SecureInferenceStatus,
    ) -> None:
        self._measurement = measurement
        self._attestation_report = attestation_report
        self._secure_inference_supported = secure_inference_supported
        self._secure_inference_status = secure_inference_status

    def _refresh_runtime_views(self) -> None:
        self._refresh_runtime_views_for_client(self._require_client())

    def _refresh_runtime_views_for_client(self, client: TASocketClient) -> None:
        (
            self._secure_inference_supported,
            self._attestation_report,
            self._secure_inference_status,
        ) = self._read_runtime_views_for_client(client, self._attestation_report)

    def _refresh_client_truth(self, client: TASocketClient) -> None:
        self._publish_client_truth(*self._read_client_truth(client))

    def _refresh_prompt_runtime_status(
        self,
        status: SecureInferenceStatus,
        *,
        use_cached_recoverable_blocker: bool,
    ) -> SecureInferenceStatus:
        self._attestation_report, prompt_status = self._merge_attested_runtime(
            self._attestation_report,
            refresh_prompt_inference_status(
                self._require_client(),
                status,
                use_cached_recoverable_blocker=use_cached_recoverable_blocker,
            ),
        )
        self._cache_prompt_runtime_status(prompt_status)
        return prompt_status

    def _refresh_attestation_state(self) -> None:
        self._refresh_client_truth(self._require_client())

    def _session_requires_attestation_refresh(
        self,
        session: ConfirmationSession,
    ) -> bool:
        if session.measurement != self._measurement:
            return True
        if session.runtime_binding_hash is None:
            return True
        return self._confirmation_runtime_evidence_requires_refresh(session.runtime_binding_hash)

    def _confirmation_runtime_evidence_requires_refresh(
        self,
        runtime_binding_hash: str,
    ) -> bool:
        attested_runtime = self._attestation_report.attested_runtime
        if self._secure_inference_status.binding_hash != runtime_binding_hash:
            return True
        if attested_runtime is None:
            return True
        return attested_runtime.binding_hash != runtime_binding_hash

    def _bind_session_attestation(
        self,
        session: ConfirmationSession,
    ) -> ConfirmationSession:
        if self._session_requires_attestation_refresh(session):
            self._refresh_attestation_state()
        attested_runtime = self._attestation_report.attested_runtime
        if self._attestation_report.measurement != session.measurement:
            msg = "Post-open-session attestation measurement does not match session evidence"
            raise RuntimeError(msg)
        if attested_runtime is None:
            msg = "Post-open-session attestation did not include a runtime snapshot"
            raise RuntimeError(msg)
        if attested_runtime.binding_hash != session.runtime_binding_hash:
            msg = "Post-open-session attestation binding hash does not match session evidence"
            raise RuntimeError(msg)
        if self._secure_inference_status.binding_hash != session.runtime_binding_hash:
            msg = "Live secure runtime binding hash does not match session evidence"
            raise RuntimeError(msg)
        return replace(
            session,
            measurement=self._measurement,
            attestation=self._attestation_report,
        )

    def _connect_client(self) -> TASocketClient:
        return self._client_factory(
            self._settings.ta_socket_path,
            self._settings.ta_socket_timeout_seconds,
        )

    def _require_client(self) -> TASocketClient:
        if self._client is not None and self._client.is_usable():
            return self._client

        last_error: OSError | RuntimeError | None = None
        for _ in range(2):
            candidate: TASocketClient | None = None
            try:
                candidate = self._connect_client()
                truth = self._read_client_truth(candidate)
            except (OSError, RuntimeError) as exc:
                if candidate is not None:
                    candidate.close()
                self._client = None
                last_error = exc
                continue
            if not candidate.is_usable():
                candidate.close()
                self._client = None
                last_error = RuntimeError(
                    "TA connection became unusable during reconnect truth refresh"
                )
                continue

            self._client = candidate
            self._publish_client_truth(*truth)
            return candidate

        assert last_error is not None
        raise last_error

    def supports_secure_inference(self) -> bool:
        return self._secure_inference_supported

    def get_secure_inference_status(self) -> SecureInferenceStatus:
        if self._client is None or not self._client.is_usable():
            self._require_client()
        else:
            self._refresh_runtime_views_for_client(self._client)
        return self._secure_inference_status

    def get_prompt_inference_status(
        self,
        *,
        use_cached_recoverable_blocker: bool = False,
    ) -> SecureInferenceStatus:
        status = self.get_secure_inference_status()
        if not self._secure_inference_supported or not status.ready:
            return status
        return self._refresh_prompt_runtime_status(
            status,
            use_cached_recoverable_blocker=use_cached_recoverable_blocker,
        )

    def _cache_prompt_runtime_status(self, status: SecureInferenceStatus) -> None:
        if status.prompt_probe_blocker is None:
            self._secure_inference_status = status
            return
        self._secure_inference_status = replace(
            status,
            message=None,
            prompt_probe_blocker=None,
        )

    def _status_for_direct_infer(self) -> SecureInferenceStatus:
        if (
            self._client is None
            or not self._client.is_usable()
            or not self._secure_inference_supported
            or not self._secure_inference_status.ready
        ):
            return self.get_secure_inference_status()
        return self._secure_inference_status

    def _read_live_base_status_for_prompt_infer(self) -> SecureInferenceStatus:
        assert self._client is not None
        (
            self._secure_inference_supported,
            self._attestation_report,
            live_base_status,
        ) = self._read_runtime_views_for_client(self._client, self._attestation_report)
        return live_base_status

    def _can_reuse_prechecked_prompt_status(
        self,
        prechecked_status: SecureInferenceStatus | None,
        live_base_status: SecureInferenceStatus,
    ) -> bool:
        if prechecked_status is None:
            return False
        return (
            prechecked_status is self._secure_inference_status
            and prechecked_status.prompt_probe_blocker is None
            and secure_inference_probe_fingerprint(prechecked_status)
            == secure_inference_probe_fingerprint(live_base_status)
        )

    def _status_for_prompt_infer(
        self,
        prechecked_status: SecureInferenceStatus | None = None,
    ) -> SecureInferenceStatus:
        if self._client is None or not self._client.is_usable():
            self._require_client()
            return self.get_prompt_inference_status()
        live_base_status = self._read_live_base_status_for_prompt_infer()
        if not self._secure_inference_supported or not live_base_status.ready:
            self._secure_inference_status = live_base_status
            return live_base_status
        if self._can_reuse_prechecked_prompt_status(prechecked_status, live_base_status):
            assert prechecked_status is not None
            return prechecked_status
        self._secure_inference_status = live_base_status
        return self._refresh_prompt_runtime_status(
            live_base_status,
            use_cached_recoverable_blocker=False,
        )

    def infer_risk_from_features(
        self,
        features: tuple[float, ...],
        threshold: float,
        *,
        include_execution_proof: bool = False,
    ) -> SecureInferenceDecision:
        status = self._status_for_direct_infer()
        if not self._secure_inference_supported:
            msg = status.message or "Secure inference protocol is not available"
            raise RuntimeError(msg)
        if not status.ready:
            msg = status.message or "Secure inference is not ready"
            raise RuntimeError(msg)
        return infer_risk_from_features(
            self._require_client(),
            features,
            threshold,
            include_execution_proof=include_execution_proof,
        )

    def infer_risk_from_prompt(
        self,
        prompt: str,
        threshold: float,
        *,
        include_execution_proof: bool = False,
        prechecked_status: SecureInferenceStatus | None = None,
    ) -> SecureInferenceDecision:
        status = self._status_for_prompt_infer(prechecked_status)
        if not self._secure_inference_supported:
            msg = status.message or "Secure inference protocol is not available"
            raise RuntimeError(msg)
        if not status.ready:
            msg = status.message or "Secure inference is not ready"
            raise RuntimeError(msg)
        if status.prompt_probe_blocker is not None:
            raise RuntimeError(status.prompt_probe_blocker)
        return infer_risk_from_prompt(
            self._require_client(),
            prompt,
            threshold,
            include_execution_proof=include_execution_proof,
        )

    def get_measurement_log(self) -> MeasurementChain:
        return get_measurement_log(self._require_client())

    def get_component_status(self) -> tuple[ComponentStatus, ...]:
        return get_component_status(self._require_client())

    def get_confirmation_runtime_evidence(
        self,
        runtime_binding_hash: str,
    ) -> ConfirmationRuntimeEvidence:
        self._refresh_attestation_state()
        attested_runtime = self._attestation_report.attested_runtime
        if attested_runtime is None:
            msg = "Post-verify attestation did not include a runtime snapshot"
            raise RuntimeError(msg)
        if attested_runtime.binding_hash != runtime_binding_hash:
            msg = "Post-verify attestation binding hash does not match confirmation runtime"
            raise RuntimeError(msg)
        if self._secure_inference_status.binding_hash != runtime_binding_hash:
            msg = "Live secure runtime binding hash does not match confirmation runtime"
            raise RuntimeError(msg)
        return ConfirmationRuntimeEvidence(
            attestation_state=self._attestation_report.state,
            runtime_binding_hash=runtime_binding_hash,
            measurement=self._measurement,
            evidence_type=self._attestation_report.evidence_type,
        )

    def get_attestation_report(self) -> AttestationReport:
        return self._attestation_report
