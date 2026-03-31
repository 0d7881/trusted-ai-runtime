"""Confirmation and artifact mixin for ``TEEEngine``."""

from __future__ import annotations

from typing import TYPE_CHECKING

from backend.app.core.action_intent import (
    ActionIntent,
    IntentAdjudication,
    PromptObservation,
    TrustedIntentMaterial,
)
from backend.app.core.decision_binding import DecisionBinding
from backend.app.policy.engine import (
    ComponentStatus,
    DerivedConfirmationMaterial,
    IssuedConfirmation,
)
from backend.app.policy.tee_runtime.artifact import provision_artifact, revoke_artifact
from backend.app.policy.tee_runtime.confirmation import (
    derive_confirmation_material,
    discard_confirmation_session,
    issue_confirmation_token,
    open_confirmation_session,
    verify_confirmation_token,
)
from backend.app.policy.tee_runtime.intent import evaluate_action_intent
from backend.app.policy.tee_runtime.sealed_storage import seal_data, unseal_data

if TYPE_CHECKING:
    from backend.app.policy.engine import AttestationReport, ConfirmationSession
    from backend.app.policy.tee_runtime.transport import TASocketClient


class TEEEngineConfirmationMixin:
    _measurement: str | None
    _attestation_report: AttestationReport

    if TYPE_CHECKING:

        def _bind_session_attestation(
            self,
            session: ConfirmationSession,
        ) -> ConfirmationSession: ...

        def _refresh_attestation_state(self) -> None: ...

        def _require_client(self) -> TASocketClient: ...

    def _discard_confirmation_session(self, session: ConfirmationSession) -> None:
        discard_confirmation_session(
            self._require_client(),
            session.session_id,
            session.capability,
        )

    def supports_trusted_confirmation(self) -> bool:
        return True

    def supports_trusted_intent_evaluation(self) -> bool:
        return True

    def evaluate_action_intent(
        self,
        action_intent: ActionIntent,
        *,
        prompt_observation: PromptObservation | None = None,
    ) -> TrustedIntentMaterial:
        return evaluate_action_intent(
            self._require_client(),
            action_intent,
            prompt_observation=prompt_observation,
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
        prompt_observation: PromptObservation | None = None,
        runtime_binding_hash: str | None = None,
        action_intent_digest: str | None = None,
        egress_intent_digest: str | None = None,
        intent_adjudication: IntentAdjudication | None = None,
        intent_adjudication_digest: str | None = None,
        execution_binding_digest: str | None = None,
        execution_input_hash: str | None = None,
        execution_proof: str | None = None,
    ) -> ConfirmationSession:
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
            prompt_observation=prompt_observation,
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
        return True

    def derive_confirmation_material(
        self,
        target: str,
        runtime_binding_hash: str,
        *,
        decision_binding: DecisionBinding,
        decision_binding_digest: str,
        action_intent: ActionIntent,
        prompt_observation: PromptObservation | None = None,
        execution_binding_digest: str | None = None,
        execution_input_hash: str | None = None,
        execution_proof: str | None = None,
    ) -> DerivedConfirmationMaterial:
        return derive_confirmation_material(
            self._require_client(),
            target,
            runtime_binding_hash,
            decision_binding=decision_binding,
            decision_binding_digest=decision_binding_digest,
            action_intent=action_intent,
            prompt_observation=prompt_observation,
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
        return seal_data(self._require_client(), data)

    def unseal(self, blob: bytes) -> bytes:
        return unseal_data(self._require_client(), blob)

    def provision_artifact(self, name: str, data: bytes) -> ComponentStatus:
        status = provision_artifact(self._require_client(), name, data)
        self._refresh_attestation_state()
        return status

    def revoke_artifact(self, component_id: int) -> None:
        revoke_artifact(self._require_client(), component_id)
        self._refresh_attestation_state()
