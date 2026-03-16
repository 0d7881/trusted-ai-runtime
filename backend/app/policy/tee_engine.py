"""Secure World runtime client backed by the mock TA process."""

from __future__ import annotations

from contextlib import suppress
from dataclasses import replace
from typing import TYPE_CHECKING

from backend.app.core.action_intent import (
    ActionIntent,
    IntentAdjudication,
    TrustedIntentMaterial,
)
from backend.app.core.decision_binding import DecisionBinding
from backend.app.core.types import (
    AttestationState,
    EndpointTrustLevel,
    RiskLevel,
    RouteDecision,
)
from backend.app.policy.engine import (
    AttestationReport,
    ComponentStatus,
    ConfirmationRuntimeEvidence,
    ConfirmationSession,
    DerivedConfirmationMaterial,
    IssuedConfirmation,
    MeasurementChain,
    PolicyEngine,
    SecureInferenceDecision,
    SecureInferenceStatus,
    attested_runtime_consistency_reason,
    merge_attested_runtime_snapshot,
)
from backend.app.policy.tee_runtime.artifact import (
    provision_artifact,
    revoke_artifact,
)
from backend.app.policy.tee_runtime.attestation import verify_attestation
from backend.app.policy.tee_runtime.confirmation import (
    derive_confirmation_material,
    discard_confirmation_session,
    issue_confirmation_token,
    open_confirmation_session,
    verify_confirmation_token,
)
from backend.app.policy.tee_runtime.evidence import get_component_status, get_measurement_log
from backend.app.policy.tee_runtime.inference import (
    infer_risk_from_features,
    infer_risk_from_prompt,
    refresh_prompt_inference_status,
    refresh_secure_inference_status,
    secure_inference_probe_fingerprint,
)
from backend.app.policy.tee_runtime.intent import evaluate_action_intent
from backend.app.policy.tee_runtime.policy_ops import classify, redact, sign_audit
from backend.app.policy.tee_runtime.sealed_storage import seal_data, unseal_data
from backend.app.policy.tee_runtime.transport import TASocketClient

if TYPE_CHECKING:
    from backend.app.core.config import Settings
    from backend.app.policy.classifier import ClassificationResult
    from backend.app.policy.redactor import RedactionResult


class TEEEngine(PolicyEngine):
    """Secure World runtime client for trusted confirmation and policy logic."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._client: TASocketClient | None = None
        self._measurement: str | None = None
        self._attestation_report = AttestationReport(state=AttestationState.NOT_APPLICABLE)
        self._secure_inference_supported = False
        self._secure_inference_status = SecureInferenceStatus(ready=False)
        self._require_client()

    @property
    def measurement(self) -> str | None:
        """Return the latest verified runtime measurement."""
        return self._measurement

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

    def _discard_confirmation_session(
        self,
        session: ConfirmationSession,
    ) -> None:
        discard_confirmation_session(
            self._require_client(),
            session.session_id,
            session.capability,
        )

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
        return TASocketClient(
            self._settings.ta_socket_path,
            self._settings.ta_socket_timeout_seconds,
        )

    def _require_client(self) -> TASocketClient:
        """Return the active runtime transport."""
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

    def classify(self, text: str) -> ClassificationResult:
        """Classify prompt risk inside the trusted runtime."""
        return classify(self._require_client(), text)

    def redact(self, text: str) -> RedactionResult:
        """Redact sensitive prompt content inside the trusted runtime."""
        return redact(self._require_client(), text)

    def decide_route(
        self,
        risk_level: RiskLevel,
        trust_level: EndpointTrustLevel,
        *,
        force_redact: bool = False,
    ) -> RouteDecision:
        """Apply the trust-level routing matrix locally."""
        if risk_level == RiskLevel.BLOCKED:
            return RouteDecision.REJECT
        if risk_level == RiskLevel.NORMAL:
            return RouteDecision.FORWARD
        if trust_level == EndpointTrustLevel.PUBLIC_CLOUD:
            return RouteDecision.REDACT_FORWARD
        if trust_level == EndpointTrustLevel.PRIVATE_CLOUD and force_redact:
            return RouteDecision.REDACT_FORWARD
        return RouteDecision.FORWARD

    def sign_audit(self, jsonl_line: str) -> str | None:
        """Sign one audit record with the Secure World key."""
        return sign_audit(self._require_client(), jsonl_line)

    def supports_trusted_confirmation(self) -> bool:
        """Return whether trusted confirmation is available."""
        return True

    def supports_trusted_intent_evaluation(self) -> bool:
        """Return whether structured intent is canonically evaluated in Secure World."""
        return True

    def evaluate_action_intent(self, action_intent: ActionIntent) -> TrustedIntentMaterial:
        """Return canonical Secure World material for one structured action intent."""
        return evaluate_action_intent(self._require_client(), action_intent)

    def supports_secure_inference(self) -> bool:
        """Return whether the runtime exposes a protected risk head."""
        return self._secure_inference_supported

    def get_secure_inference_status(self) -> SecureInferenceStatus:
        """Return the current secure inference status."""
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
        """Return the current prompt-path secure inference status."""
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
        """Return a live status snapshot before short-circuiting direct infer."""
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
        """Return a live prompt-inference status snapshot before short-circuiting."""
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
        """Run the protected risk head on Normal World features.

        Always uses the shared-memory path: register → bind → consume → infer → zeroize.
        """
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
        """Run the protected tokenizer+encoder+head pipeline on the raw prompt."""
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
        """Return the PCR-extend measurement chain from the Secure World."""
        return get_measurement_log(self._require_client())

    def get_component_status(self) -> tuple[ComponentStatus, ...]:
        """Return lifecycle status of protected compute components."""
        return get_component_status(self._require_client())

    def get_confirmation_runtime_evidence(
        self,
        runtime_binding_hash: str,
    ) -> ConfirmationRuntimeEvidence:
        """Return attestation evidence bound to one verified confirmation runtime."""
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

    def open_confirmation_session(
        self,
        request_id: str,
        target: str,
        rights: tuple[str, ...],
        *,
        action_digest: str | None = None,
        action_summary: str | None = None,
        display_hash: str | None = None,
        decision_binding: DecisionBinding | None = None,
        decision_binding_digest: str | None = None,
        action_intent: ActionIntent | None = None,
        runtime_binding_hash: str | None = None,
        action_intent_digest: str | None = None,
        egress_intent_digest: str | None = None,
        intent_adjudication: IntentAdjudication | None = None,
        intent_adjudication_digest: str | None = None,
        execution_binding_digest: str | None = None,
        execution_input_hash: str | None = None,
        execution_proof: str | None = None,
    ) -> ConfirmationSession:
        """Open a trusted confirmation session."""
        session = open_confirmation_session(
            self._require_client(),
            request_id,
            target,
            rights,
            self._measurement,
            self._attestation_report,
            action_digest=action_digest,
            action_summary=action_summary,
            display_hash=display_hash,
            decision_binding=decision_binding,
            decision_binding_digest=decision_binding_digest,
            action_intent=action_intent,
            runtime_binding_hash=runtime_binding_hash,
            action_intent_digest=action_intent_digest,
            egress_intent_digest=egress_intent_digest,
            intent_adjudication=intent_adjudication,
            intent_adjudication_digest=intent_adjudication_digest,
            execution_binding_digest=execution_binding_digest,
            execution_input_hash=execution_input_hash,
            execution_proof=execution_proof,
        )
        try:
            return self._bind_session_attestation(session)
        except RuntimeError as exc:
            try:
                self._discard_confirmation_session(session)
            except RuntimeError as discard_exc:
                msg = (
                    f"{exc}. Failed to discard post-open confirmation session {session.session_id}"
                )
                raise RuntimeError(msg) from discard_exc
            raise

    def supports_trusted_confirmation_material(self) -> bool:
        """Return whether the TA can derive canonical approval material."""
        return True

    def derive_confirmation_material(
        self,
        target: str,
        runtime_binding_hash: str,
        *,
        decision_binding: DecisionBinding,
        decision_binding_digest: str,
        action_intent: ActionIntent,
        execution_binding_digest: str | None = None,
        execution_input_hash: str | None = None,
        execution_proof: str | None = None,
    ) -> DerivedConfirmationMaterial:
        """Derive canonical approval material inside the TA."""
        return derive_confirmation_material(
            self._require_client(),
            target,
            runtime_binding_hash,
            decision_binding=decision_binding,
            decision_binding_digest=decision_binding_digest,
            action_intent=action_intent,
            execution_binding_digest=execution_binding_digest,
            execution_input_hash=execution_input_hash,
            execution_proof=execution_proof,
        )

    def issue_confirmation_token(
        self,
        session_id: str,
        capability: str,
        action_digest: str,
        action_summary: str,
        display_hash: str,
        runtime_binding_hash: str,
        *,
        action_intent_digest: str | None = None,
        egress_intent_digest: str | None = None,
    ) -> IssuedConfirmation:
        """Issue a confirmation token for a bound action."""
        return issue_confirmation_token(
            self._require_client(),
            session_id,
            capability,
            action_digest,
            action_summary,
            display_hash,
            runtime_binding_hash,
            action_intent_digest=action_intent_digest,
            egress_intent_digest=egress_intent_digest,
        )

    def verify_confirmation_token(
        self,
        session_id: str,
        capability: str,
        action_digest: str,
        action_summary: str,
        display_hash: str,
        runtime_binding_hash: str,
        token: str,
        *,
        action_intent_digest: str | None = None,
        egress_intent_digest: str | None = None,
    ) -> bool:
        """Verify a confirmation token against the bound action."""
        return verify_confirmation_token(
            self._require_client(),
            session_id,
            capability,
            action_digest,
            action_summary,
            display_hash,
            runtime_binding_hash,
            token,
            action_intent_digest=action_intent_digest,
            egress_intent_digest=egress_intent_digest,
        )

    def seal(self, data: bytes) -> bytes:
        """Seal data bound to the current Secure World measurement state."""
        return seal_data(self._require_client(), data)

    def unseal(self, blob: bytes) -> bytes:
        """Unseal a measurement-bound blob from the Secure World."""
        return unseal_data(self._require_client(), blob)

    def provision_artifact(self, name: str, data: bytes) -> ComponentStatus:
        """Provision a protected artifact into the Secure World runtime."""
        status = provision_artifact(self._require_client(), name, data)
        self._refresh_attestation_state()
        return status

    def revoke_artifact(self, component_id: int) -> None:
        """Revoke a protected artifact from the Secure World runtime."""
        revoke_artifact(self._require_client(), component_id)
        self._refresh_attestation_state()

    def get_attestation_report(self) -> AttestationReport:
        """Return the verified attestation report for the active runtime."""
        return self._attestation_report

    def close(self) -> None:
        """Close the runtime transport."""
        if self._client is None:
            return
        self._client.close()
        self._client = None

    def __del__(self) -> None:
        """Best-effort runtime transport cleanup."""
        with suppress(OSError):
            self.close()
