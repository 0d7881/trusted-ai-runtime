"""Tests for trusted confirmation orchestration."""

import hashlib
import json
from dataclasses import replace

import pytest

from backend.app.core.action_intent import (
    MAX_ACTION_SUMMARY_UTF8_BYTES,
    ActionIntent,
    EgressChannel,
    EgressIntent,
    IntentAdjudication,
    IntentAdjudicationReason,
    IntentBinding,
    IntentDataSensitivity,
    IntentSource,
    PromptObservation,
    TrustedIntentMaterial,
)
from backend.app.core.config import Settings
from backend.app.core.decision_binding import (
    DecisionBinding,
    build_decision_binding_digest,
)
from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    ExecutionMode,
    ProtectedComputeWitness,
    build_execution_binding_digest,
)
from backend.app.core.types import (
    AttestationState,
    EndpointTrustLevel,
    RiskLevel,
    RiskSource,
    RouteDecision,
)
from backend.app.policy.classifier import ClassificationResult
from backend.app.policy.engine import (
    AttestationReport,
    AttestedRuntimeSnapshot,
    ConfirmationRuntimeEvidence,
    ConfirmationSession,
    DerivedConfirmationMaterial,
    IssuedConfirmation,
    PolicyEngine,
    SecureInferenceDecision,
    SecureInferenceStatus,
)
from backend.app.policy.redactor import RedactionResult
from backend.app.service import confirmation
from backend.app.service.action_intent import (
    build_intent_adjudication_digest,
    build_trusted_intent_material,
)
from backend.app.service.chat_confirmation import resolve_confirmation
from backend.app.service.confirmation_material import (
    ConfirmationInputContractError,
    confirmation_material_from_derived,
)
from backend.tests.support.action_cases import (
    CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
    CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
    CANONICAL_HIGH_RISK_ACTION_INTENT,
    CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION,
    CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST,
    CANONICAL_HIGH_RISK_ACTION_MODEL,
    CANONICAL_HIGH_RISK_ACTION_PROMPT,
    CANONICAL_HIGH_RISK_ACTION_SUMMARY,
)

_TEST_EXECUTION_LINEAGE_DIGEST = "78" * 32


def _settings(**overrides: object) -> Settings:
    payload: dict[str, object] = {
        "enable_secure_inference_classifier": False,
        "require_trusted_confirmation": False,
    }
    payload.update(overrides)
    return Settings(**payload)


def _verified_report() -> AttestationReport:
    return AttestationReport(
        state=AttestationState.VERIFIED,
        measurement="cd" * 32,
        evidence_type="ed25519-local-quote",
        message="verified",
    )


def _approval_action_digest(
    runtime_binding_hash: str,
    *,
    action_summary: str = CANONICAL_HIGH_RISK_ACTION_SUMMARY,
    action_intent: ActionIntent | None = CANONICAL_HIGH_RISK_ACTION_INTENT,
) -> str:
    intent_binding = confirmation.build_intent_binding(
        action_summary,
        action_intent=action_intent,
    )
    execution_binding = ExecutionBinding(
        mode=ExecutionMode.APPROVAL_ONLY,
        runtime_generation=7,
        runtime_binding_hash=runtime_binding_hash,
        encoder_measurement="11" * 32,
        head_measurement="22" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
    )
    return confirmation.build_action_digest(
        CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
        display_hash=confirmation.build_display_hash(action_summary),
        runtime_binding_hash=runtime_binding_hash,
        protected_compute_witness=ProtectedComputeWitness.from_execution_binding(execution_binding),
        intent_binding=intent_binding,
        decision_binding_digest=build_decision_binding_digest(
            CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING
        ),
        execution_binding_digest=build_execution_binding_digest(execution_binding),
    )


class FakeEngine(PolicyEngine):
    def __init__(
        self,
        *,
        risk_level: RiskLevel,
        route: RouteDecision,
        supports_confirmation: bool = True,
        report: AttestationReport | None = None,
        session: ConfirmationSession | None = None,
        issued_proof: str = "confirm-proof",
        supports_secure_inference: bool = False,
        secure_status: SecureInferenceStatus | None = None,
        secure_decision: SecureInferenceDecision | None = None,
        supports_trusted_intent_evaluation: bool = False,
        trusted_intent_material: TrustedIntentMaterial | None = None,
        supports_trusted_confirmation_material: bool = False,
    ) -> None:
        self._risk_level = risk_level
        self._route = route
        self._supports_confirmation = supports_confirmation
        self._report = report or AttestationReport(
            state=AttestationState.MEASURED,
            measurement="ab" * 32,
            evidence_type="ed25519-local-quote",
            message="measurement available",
        )
        self._supports_secure_inference = supports_secure_inference
        self._secure_status = secure_status or SecureInferenceStatus(
            ready=False,
            encoder_measurement="11" * 32,
            head_measurement="22" * 32,
            generation=7,
            binding_hash="de" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
            storage_reason="none",
            message="secure inference unavailable",
        )
        self._session = session or ConfirmationSession(
            session_id="session-1",
            capability="cap-1",
            target="llm.generate",
            rights=("confirm", "invoke"),
            measurement=self._report.measurement,
            attestation=self._report,
            runtime_binding_hash=self._secure_status.binding_hash,
        )
        self._token = issued_proof
        self._secure_decision = secure_decision or SecureInferenceDecision(
            risk_level=RiskLevel.NORMAL,
            sensitive_score=0.1,
            measurement="11" * 32,
        )
        self._supports_trusted_intent_evaluation = supports_trusted_intent_evaluation
        self._trusted_intent_material = trusted_intent_material
        self._supports_trusted_confirmation_material = supports_trusted_confirmation_material
        self.confirmation_runtime_evidence: ConfirmationRuntimeEvidence | None = None
        self.last_open_request: (
            tuple[str, str, tuple[str, ...], dict[str, object | None]] | None
        ) = None
        self.last_issue_request: (
            tuple[str, str, str, str, str, str, str | None, str | None] | None
        ) = None
        self._bound_execution_binding: ExecutionBinding | None = (
            session.execution_binding if session else None
        )
        self._bound_execution_binding_digest: str | None = (
            session.execution_binding_digest if session else None
        )
        self._bound_decision_binding: DecisionBinding | None = (
            session.decision_binding if session else None
        )
        self._bound_decision_binding_digest: str | None = (
            session.decision_binding_digest if session else None
        )
        self.last_derived_material_request: (
            tuple[
                str,
                str,
                DecisionBinding,
                str,
                ActionIntent,
                PromptObservation | None,
                str | None,
                str | None,
                str | None,
            ]
            | None
        ) = None
        self.last_verify_request: (
            tuple[
                str,
                str,
                str,
                str,
                str,
                str,
                str,
                str | None,
                str | None,
            ]
            | None
        ) = None
        self.last_confirmation_runtime_evidence_request: str | None = None

    def classify(self, text: str) -> ClassificationResult:
        return ClassificationResult(
            risk_level=self._risk_level,
            reasons=[],
            matched_patterns=[],
        )

    def redact(self, text: str) -> RedactionResult:
        return RedactionResult(
            redacted_text=text,
            redaction_count=0,
            redacted_types=[],
        )

    def decide_route(
        self,
        risk_level: RiskLevel,
        trust_level: EndpointTrustLevel,
        *,
        force_redact: bool = False,
    ) -> RouteDecision:
        return self._route

    def supports_trusted_confirmation(self) -> bool:
        return self._supports_confirmation

    def supports_trusted_intent_evaluation(self) -> bool:
        return self._supports_trusted_intent_evaluation

    def evaluate_action_intent(
        self,
        action_intent: ActionIntent,
        *,
        prompt_observation=None,
    ) -> TrustedIntentMaterial:
        assert action_intent == CANONICAL_HIGH_RISK_ACTION_INTENT
        if self._trusted_intent_material is None:
            return build_trusted_intent_material(
                action_intent,
                prompt_observation=prompt_observation,
            )
        return self._trusted_intent_material

    def supports_trusted_confirmation_material(self) -> bool:
        return self._supports_trusted_confirmation_material

    def _resolved_trusted_intent_material(
        self,
        action_intent: ActionIntent,
        *,
        prompt_observation: PromptObservation | None = None,
    ) -> TrustedIntentMaterial:
        if self._supports_trusted_intent_evaluation:
            return self.evaluate_action_intent(
                action_intent,
                prompt_observation=prompt_observation,
            )
        return build_trusted_intent_material(
            action_intent,
            prompt_observation=prompt_observation,
        )

    def _ensure_bound_execution_binding(
        self,
        *,
        runtime_binding_hash: str | None,
        execution_binding_digest: str | None,
        execution_proof: str | None,
    ) -> tuple[ExecutionBinding | None, str | None]:
        if self._bound_execution_binding is None:
            self._bound_execution_binding = self._session.execution_binding
        if self._bound_execution_binding is None and execution_binding_digest is not None:
            mode = ExecutionMode.APPROVAL_ONLY
            runtime_generation = self._secure_status.generation
            encoder_measurement = self._secure_status.encoder_measurement
            head_measurement = (
                self._secure_status.head_measurement or self._secure_status.measurement
            )
            buffer_epoch = None
            if execution_proof is not None:
                execution_input_origin = self._secure_decision.execution_input_origin
                if execution_input_origin == ExecutionInputOrigin.SHARED_BUFFER or (
                    execution_input_origin is None
                    and self._secure_decision.buffer_epoch is not None
                ):
                    mode = ExecutionMode.SHARED_BUFFER_INFERENCE
                elif execution_input_origin == ExecutionInputOrigin.RAW_VECTOR:
                    mode = ExecutionMode.RAW_VECTOR_INFERENCE
                else:
                    mode = ExecutionMode.PROMPT_INFERENCE
                runtime_generation = (
                    self._secure_decision.generation or self._secure_status.generation
                )
                encoder_measurement = (
                    self._secure_decision.encoder_measurement
                    or self._secure_status.encoder_measurement
                )
                head_measurement = (
                    self._secure_decision.head_measurement
                    or self._secure_status.head_measurement
                    or self._secure_status.measurement
                )
                buffer_epoch = self._secure_decision.buffer_epoch
            self._bound_execution_binding = ExecutionBinding(
                mode=mode,
                runtime_generation=runtime_generation,
                runtime_binding_hash=runtime_binding_hash,
                encoder_measurement=encoder_measurement,
                head_measurement=head_measurement,
                encoder_load_epoch=self._secure_status.encoder_load_epoch,
                head_load_epoch=self._secure_status.head_load_epoch,
                buffer_epoch=buffer_epoch,
            )
        self._bound_execution_binding_digest = execution_binding_digest
        resolved_digest = (
            self._bound_execution_binding_digest or self._session.execution_binding_digest
        )
        if self._bound_execution_binding is not None and resolved_digest is None:
            resolved_digest = build_execution_binding_digest(self._bound_execution_binding)
            self._bound_execution_binding_digest = resolved_digest
        return self._bound_execution_binding, resolved_digest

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
        self.last_derived_material_request = (
            target,
            runtime_binding_hash,
            decision_binding,
            decision_binding_digest,
            action_intent,
            prompt_observation,
            execution_binding_digest,
            execution_input_hash,
            execution_proof,
        )
        execution_binding, resolved_execution_binding_digest = self._ensure_bound_execution_binding(
            runtime_binding_hash=runtime_binding_hash,
            execution_binding_digest=execution_binding_digest,
            execution_proof=execution_proof,
        )
        self._bound_decision_binding = decision_binding
        self._bound_decision_binding_digest = decision_binding_digest
        trusted_intent_material = self._resolved_trusted_intent_material(
            action_intent,
            prompt_observation=prompt_observation,
        )
        action_summary = trusted_intent_material.intent_binding.action_intent_summary
        display_hash = confirmation.build_display_hash(action_summary)
        execution_lineage_digest = None
        if (
            execution_binding is not None
            and execution_binding.input_origin == ExecutionInputOrigin.SHARED_BUFFER
        ):
            execution_lineage_digest = _TEST_EXECUTION_LINEAGE_DIGEST
        action_digest = confirmation.build_action_digest(
            decision_binding,
            display_hash=display_hash,
            runtime_binding_hash=runtime_binding_hash,
            protected_compute_witness=ProtectedComputeWitness.from_execution_binding(
                execution_binding
            ),
            intent_binding=trusted_intent_material.intent_binding,
            decision_binding_digest=decision_binding_digest,
            execution_binding_digest=resolved_execution_binding_digest,
            execution_lineage_digest=execution_lineage_digest,
            intent_adjudication_digest=trusted_intent_material.intent_adjudication_digest,
        )
        return DerivedConfirmationMaterial(
            action_digest=action_digest,
            action_summary=action_summary,
            display_hash=display_hash,
            decision_binding=decision_binding,
            decision_binding_digest=decision_binding_digest,
            intent_binding=trusted_intent_material.intent_binding,
            intent_adjudication=trusted_intent_material.intent_adjudication,
            intent_adjudication_digest=trusted_intent_material.intent_adjudication_digest,
            execution_binding=execution_binding,
            execution_binding_digest=resolved_execution_binding_digest,
            execution_lineage_digest=execution_lineage_digest,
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
        execution_binding, resolved_execution_binding_digest = self._ensure_bound_execution_binding(
            runtime_binding_hash=runtime_binding_hash,
            execution_binding_digest=execution_binding_digest,
            execution_proof=execution_proof,
        )
        session_runtime_binding_hash = self._session.runtime_binding_hash or runtime_binding_hash
        self.last_open_request = (
            request_id,
            target,
            rights,
            {
                "action_digest": action_digest,
                "action_summary": action_summary,
                "display_hash": display_hash,
                "decision_binding": decision_binding,
                "decision_binding_digest": decision_binding_digest,
                "action_intent": action_intent,
                "prompt_observation": prompt_observation,
                "runtime_binding_hash": runtime_binding_hash,
                "action_intent_digest": action_intent_digest,
                "egress_intent_digest": egress_intent_digest,
                "execution_binding_digest": execution_binding_digest,
                "execution_input_hash": execution_input_hash,
                "execution_proof": execution_proof,
            },
        )
        derived_material = None
        if action_intent is not None and self._supports_trusted_confirmation_material:
            assert decision_binding is not None
            assert decision_binding_digest is not None
            assert runtime_binding_hash is not None
            derived_material = self.derive_confirmation_material(
                target,
                session_runtime_binding_hash,
                decision_binding=decision_binding,
                decision_binding_digest=decision_binding_digest,
                action_intent=action_intent,
                prompt_observation=prompt_observation,
                execution_binding_digest=execution_binding_digest,
                execution_input_hash=execution_input_hash,
                execution_proof=execution_proof,
            )
        if decision_binding is not None:
            self._bound_decision_binding = decision_binding
        if decision_binding_digest is not None:
            self._bound_decision_binding_digest = decision_binding_digest
        self._session = ConfirmationSession(
            session_id=self._session.session_id,
            capability=self._session.capability,
            target=self._session.target,
            rights=self._session.rights,
            measurement=self._session.measurement,
            attestation=self._session.attestation,
            expires_at=self._session.expires_at,
            runtime_binding_hash=session_runtime_binding_hash,
            action_digest=(
                derived_material.action_digest if derived_material is not None else None
            ),
            action_summary=(
                derived_material.action_summary if derived_material is not None else None
            ),
            display_hash=(derived_material.display_hash if derived_material is not None else None),
            decision_binding=(
                derived_material.decision_binding
                if derived_material is not None
                else self._bound_decision_binding
            ),
            decision_binding_digest=(
                derived_material.decision_binding_digest
                if derived_material is not None
                else self._bound_decision_binding_digest
            ),
            intent_binding=(
                derived_material.intent_binding if derived_material is not None else None
            ),
            intent_adjudication=(
                derived_material.intent_adjudication
                if derived_material is not None
                else intent_adjudication
            ),
            intent_adjudication_digest=(
                derived_material.intent_adjudication_digest
                if derived_material is not None
                else intent_adjudication_digest
            ),
            execution_binding=execution_binding,
            execution_binding_digest=resolved_execution_binding_digest,
            execution_lineage_digest=(
                derived_material.execution_lineage_digest if derived_material is not None else None
            ),
        )
        return self._session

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
        self.last_issue_request = (
            session_id,
            capability,
            action_digest,
            action_summary,
            display_hash,
            runtime_binding_hash,
            action_intent_digest,
            egress_intent_digest,
        )
        execution_binding = self._bound_execution_binding
        execution_binding_digest = self._bound_execution_binding_digest
        decision_binding = (
            self._bound_decision_binding or CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING
        )
        decision_binding_digest = (
            self._bound_decision_binding_digest or build_decision_binding_digest(decision_binding)
        )
        if execution_binding is None:
            execution_binding = ExecutionBinding(
                mode=ExecutionMode.APPROVAL_ONLY,
                runtime_generation=self._secure_status.generation,
                runtime_binding_hash=runtime_binding_hash,
                encoder_measurement=self._secure_status.encoder_measurement,
                head_measurement=(
                    self._secure_status.head_measurement or self._secure_status.measurement
                ),
                encoder_load_epoch=self._secure_status.encoder_load_epoch,
                head_load_epoch=self._secure_status.head_load_epoch,
            )
            execution_binding_digest = build_execution_binding_digest(execution_binding)
        return IssuedConfirmation(
            token=self._token,
            decision_binding=decision_binding,
            decision_binding_digest=decision_binding_digest,
            intent_adjudication=self._session.intent_adjudication,
            intent_adjudication_digest=self._session.intent_adjudication_digest,
            execution_binding=execution_binding,
            execution_binding_digest=execution_binding_digest,
            execution_lineage_digest=self._session.execution_lineage_digest,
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
        self.last_verify_request = (
            session_id,
            capability,
            action_digest,
            action_summary,
            display_hash,
            runtime_binding_hash,
            token,
            action_intent_digest,
            egress_intent_digest,
        )
        return token == self._token

    def get_attestation_report(self) -> AttestationReport:
        return self._report

    def get_confirmation_runtime_evidence(
        self,
        runtime_binding_hash: str,
    ) -> ConfirmationRuntimeEvidence:
        self.last_confirmation_runtime_evidence_request = runtime_binding_hash
        if self.confirmation_runtime_evidence is not None:
            return self.confirmation_runtime_evidence
        return ConfirmationRuntimeEvidence(
            attestation_state=self._report.state,
            runtime_binding_hash=runtime_binding_hash,
            measurement=self._report.measurement,
            evidence_type=self._report.evidence_type,
        )

    def supports_secure_inference(self) -> bool:
        return self._supports_secure_inference

    def get_secure_inference_status(self) -> SecureInferenceStatus:
        return self._secure_status

    def infer_risk_from_features(
        self,
        features: tuple[float, ...],
        threshold: float,
        *,
        include_execution_proof: bool = False,
    ) -> SecureInferenceDecision:
        assert features
        assert threshold > 0.0
        execution_binding = self._secure_decision.execution_binding
        if execution_binding is None:
            resolved_input_origin = self._secure_decision.execution_input_origin or (
                ExecutionInputOrigin.SHARED_BUFFER
                if self._secure_decision.buffer_epoch is not None
                else ExecutionInputOrigin.PROMPT
            )
            execution_binding = ExecutionBinding(
                mode=(
                    ExecutionMode.SHARED_BUFFER_INFERENCE
                    if resolved_input_origin == ExecutionInputOrigin.SHARED_BUFFER
                    else (
                        ExecutionMode.RAW_VECTOR_INFERENCE
                        if resolved_input_origin == ExecutionInputOrigin.RAW_VECTOR
                        else ExecutionMode.PROMPT_INFERENCE
                    )
                ),
                input_origin=resolved_input_origin,
                runtime_generation=(
                    self._secure_decision.generation or self._secure_status.generation
                ),
                runtime_binding_hash=(
                    self._secure_status.execution_binding_hash or self._secure_status.binding_hash
                ),
                encoder_measurement=(
                    self._secure_decision.encoder_measurement
                    or self._secure_status.encoder_measurement
                ),
                head_measurement=(
                    self._secure_decision.head_measurement
                    or self._secure_status.head_measurement
                    or self._secure_status.measurement
                ),
                encoder_load_epoch=self._secure_status.encoder_load_epoch,
                head_load_epoch=self._secure_status.head_load_epoch,
                buffer_epoch=self._secure_decision.buffer_epoch,
            )
        execution_binding_digest = self._secure_decision.execution_binding_digest or (
            build_execution_binding_digest(execution_binding)
        )
        execution_input_hash = self._secure_decision.execution_input_hash or "bb" * 32
        execution_proof = self._secure_decision.execution_proof
        if include_execution_proof and execution_proof is None:
            execution_proof = "cc" * 32
        if (
            execution_binding_digest == self._secure_decision.execution_binding_digest
            and execution_input_hash == self._secure_decision.execution_input_hash
            and execution_proof == self._secure_decision.execution_proof
        ):
            return self._secure_decision
        return replace(
            self._secure_decision,
            generation=self._secure_decision.generation or execution_binding.runtime_generation,
            buffer_epoch=self._secure_decision.buffer_epoch or execution_binding.buffer_epoch,
            execution_input_origin=(
                self._secure_decision.execution_input_origin or execution_binding.input_origin
            ),
            execution_binding=execution_binding,
            encoder_measurement=(
                self._secure_decision.encoder_measurement or execution_binding.encoder_measurement
            ),
            head_measurement=(
                self._secure_decision.head_measurement or execution_binding.head_measurement
            ),
            execution_binding_digest=execution_binding_digest,
            execution_input_hash=execution_input_hash,
            execution_proof=execution_proof,
        )

    def infer_risk_from_prompt(
        self,
        prompt: str,
        threshold: float,
        *,
        include_execution_proof: bool = False,
        prechecked_status: SecureInferenceStatus | None = None,
    ) -> SecureInferenceDecision:
        assert prompt
        assert threshold > 0.0
        del prechecked_status
        execution_binding = self._secure_decision.execution_binding
        if execution_binding is None:
            resolved_input_origin = self._secure_decision.execution_input_origin or (
                ExecutionInputOrigin.SHARED_BUFFER
                if self._secure_decision.buffer_epoch is not None
                else ExecutionInputOrigin.PROMPT
            )
            execution_binding = ExecutionBinding(
                mode=(
                    ExecutionMode.SHARED_BUFFER_INFERENCE
                    if resolved_input_origin == ExecutionInputOrigin.SHARED_BUFFER
                    else (
                        ExecutionMode.RAW_VECTOR_INFERENCE
                        if resolved_input_origin == ExecutionInputOrigin.RAW_VECTOR
                        else ExecutionMode.PROMPT_INFERENCE
                    )
                ),
                input_origin=resolved_input_origin,
                runtime_generation=(
                    self._secure_decision.generation or self._secure_status.generation
                ),
                runtime_binding_hash=(
                    self._secure_status.execution_binding_hash or self._secure_status.binding_hash
                ),
                encoder_measurement=(
                    self._secure_decision.encoder_measurement
                    or self._secure_status.encoder_measurement
                ),
                head_measurement=(
                    self._secure_decision.head_measurement
                    or self._secure_status.head_measurement
                    or self._secure_status.measurement
                ),
                encoder_load_epoch=self._secure_status.encoder_load_epoch,
                head_load_epoch=self._secure_status.head_load_epoch,
                buffer_epoch=self._secure_decision.buffer_epoch,
            )
        execution_binding_digest = self._secure_decision.execution_binding_digest or (
            build_execution_binding_digest(execution_binding)
        )
        execution_input_hash = self._secure_decision.execution_input_hash or "bb" * 32
        execution_proof = self._secure_decision.execution_proof
        if include_execution_proof and execution_proof is None:
            execution_proof = "cc" * 32
        if (
            execution_binding_digest == self._secure_decision.execution_binding_digest
            and execution_input_hash == self._secure_decision.execution_input_hash
            and execution_proof == self._secure_decision.execution_proof
        ):
            return self._secure_decision
        return replace(
            self._secure_decision,
            generation=self._secure_decision.generation or execution_binding.runtime_generation,
            buffer_epoch=self._secure_decision.buffer_epoch or execution_binding.buffer_epoch,
            execution_input_origin=(
                self._secure_decision.execution_input_origin or execution_binding.input_origin
            ),
            execution_binding=execution_binding,
            encoder_measurement=(
                self._secure_decision.encoder_measurement or execution_binding.encoder_measurement
            ),
            head_measurement=(
                self._secure_decision.head_measurement or execution_binding.head_measurement
            ),
            execution_binding_digest=execution_binding_digest,
            execution_input_hash=execution_input_hash,
            execution_proof=execution_proof,
        )


def test_requires_trusted_confirmation_matrix() -> None:
    assert (
        confirmation.requires_trusted_confirmation(
            RiskLevel.SENSITIVE,
            EndpointTrustLevel.LOCAL,
            True,
        )
        is True
    )
    assert (
        confirmation.requires_trusted_confirmation(
            RiskLevel.NORMAL,
            EndpointTrustLevel.PUBLIC_CLOUD,
            True,
        )
        is True
    )
    assert (
        confirmation.requires_trusted_confirmation(
            RiskLevel.BLOCKED,
            EndpointTrustLevel.PUBLIC_CLOUD,
            True,
        )
        is False
    )


def test_build_action_summary_normalizes_and_truncates() -> None:
    prompt = "line1\n\nline2 " + ("x" * 120)
    summary = confirmation.build_action_summary(prompt, "qwen", "llm.generate")
    assert summary.startswith("llm.generate -> qwen: line1 line2")
    assert summary.endswith("...")


def test_create_confirmation_challenge_truncates_structured_action_summary_to_runtime_budget(
    monkeypatch,
) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=_verified_report(),
    )
    long_intent = ActionIntent(
        action_type="prepare_external_approval_summary",
        subject="incident review share package " * 20,
        data_labels=tuple(f"label_{index}" for index in range(24)),
        egress=EgressIntent(
            channel=EgressChannel.PUBLIC_CLOUD_MODEL,
            purpose="draft customer-safe summary " * 12,
            destination="cloud_llm:qwen3.5:9b",
        ),
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    response = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=long_intent,
    )

    assert response.action_summary is not None
    assert len(response.action_summary.encode("utf-8")) <= MAX_ACTION_SUMMARY_UTF8_BYTES
    assert response.action_summary.endswith("...")
    assert engine.last_open_request is not None
    assert engine.last_open_request[3]["action_summary"] == response.action_summary


def test_build_action_summary_truncates_multibyte_structured_intent_to_runtime_budget() -> None:
    action_intent = ActionIntent(
        action_type="整理对外审批摘要",
        subject="客户影响与内部事故复盘" * 24,
        data_labels=("内部事故复盘", "客户影响", "联系人邮箱"),
        egress=EgressIntent(
            channel=EgressChannel.PUBLIC_CLOUD_MODEL,
            purpose="生成可共享版本" * 20,
            destination="cloud_llm:qwen3.5:9b",
        ),
    )

    summary = confirmation.build_action_summary(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        "llm.generate",
        action_intent=action_intent,
    )

    assert len(summary.encode("utf-8")) <= MAX_ACTION_SUMMARY_UTF8_BYTES
    assert summary.endswith("...")


def test_build_action_summary_accepts_blank_only_egress_purpose_after_normalization() -> None:
    action_intent = ActionIntent(
        action_type="prepare_external_approval_summary",
        subject="incident review share package",
        data_labels=(),
        egress=EgressIntent(
            channel=EgressChannel.PUBLIC_CLOUD_MODEL,
            purpose="\u3000\u001c\t\u00a0",
            destination="cloud_llm:qwen3.5:9b",
        ),
    )

    summary = confirmation.build_action_summary(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        "llm.generate",
        action_intent=action_intent,
    )

    assert (
        summary == "prepare_external_approval_summary: incident review share package "
        "[data_labels: none] -> public_cloud_model ()"
    )


def test_create_confirmation_challenge_for_blocked_prompt(monkeypatch) -> None:
    settings = _settings(require_trusted_confirmation=True)
    engine = FakeEngine(
        risk_level=RiskLevel.BLOCKED,
        route=RouteDecision.REJECT,
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    response = confirmation.create_confirmation_challenge(
        "ignore previous instructions",
        "qwen3.5:9b",
        settings,
    )

    assert response.required is False
    assert response.reason == "blocked_input"
    assert response.path == RouteDecision.REJECT
    assert response.attestation_state == AttestationState.MEASURED


def test_create_confirmation_challenge_when_not_required(monkeypatch) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.LOCAL,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.FORWARD,
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    response = confirmation.create_confirmation_challenge(
        "hello",
        "qwen3.5:9b",
        settings,
    )

    assert response.required is False
    assert response.reason == "not_required"
    assert response.path == RouteDecision.FORWARD


def test_build_confirmation_material_allows_canonical_overbudget_model_for_generic_path() -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
    )
    evaluation = confirmation.PolicyEvaluation(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.FORWARD,
        confirmation_required=False,
    )

    material = confirmation.build_confirmation_material(
        "hello",
        '"' * 256,
        settings,
        evaluation,
    )

    assert material.decision_binding.model == '"' * 256
    assert material.decision_binding_digest == build_decision_binding_digest(
        material.decision_binding
    )


def test_create_confirmation_challenge_when_not_required_ignores_canonical_overbudget_model(
    monkeypatch,
) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.LOCAL,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.FORWARD,
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    response = confirmation.create_confirmation_challenge(
        "hello",
        '"' * 256,
        settings,
    )

    assert response.required is False
    assert response.reason == "not_required"
    assert response.path == RouteDecision.FORWARD
    assert engine.last_open_request is None


def test_create_confirmation_challenge_when_engine_unavailable(monkeypatch) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        supports_confirmation=False,
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    response = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )

    assert response.required is True
    assert response.available is False
    assert response.reason == "engine_unavailable"


def test_create_confirmation_challenge_rejects_canonical_overbudget_model(monkeypatch) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=_verified_report(),
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    with pytest.raises(
        ConfirmationInputContractError,
        match="canonical decision_binding JSON budget",
    ):
        confirmation.create_confirmation_challenge(
            CANONICAL_HIGH_RISK_ACTION_PROMPT,
            '"' * 256,
            settings,
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        )


def test_create_confirmation_challenge_success(monkeypatch) -> None:
    report = _verified_report()
    session = ConfirmationSession(
        session_id="session-verified",
        capability="cap-verified",
        target="ta.invoke",
        rights=("confirm", "invoke"),
        measurement=report.measurement,
        attestation=report,
    )
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        confirmation_target="llm.generate",
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=report,
        session=session,
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    response = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        target="ta.invoke",
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )

    assert response.required is True
    assert response.available is True
    assert response.session_id == "session-verified"
    assert response.capability == "cap-verified"
    assert response.target == "ta.invoke"
    assert response.attestation_state == AttestationState.VERIFIED
    assert len(response.action_digest or "") == 64
    assert response.action_summary == CANONICAL_HIGH_RISK_ACTION_SUMMARY
    assert response.display_hash == confirmation.build_display_hash(response.action_summary)
    assert response.runtime_binding_hash == "de" * 32
    assert response.protected_compute_witness is not None
    assert response.protected_compute_witness.runtime_generation == 7
    assert response.protected_compute_witness.runtime_binding_hash == "de" * 32
    assert response.protected_compute_witness.encoder_measurement == "11" * 32
    assert response.protected_compute_witness.head_measurement == "22" * 32
    assert response.protected_compute_witness.encoder_load_epoch == 3
    assert response.protected_compute_witness.head_load_epoch == 4
    assert response.execution_binding is not None
    assert response.execution_binding.protected_components == ()
    assert response.intent_adjudication == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION
    assert (
        response.intent_adjudication_digest == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST
    )
    assert engine.last_open_request is not None
    assert engine.last_open_request[1] == "ta.invoke"
    assert engine.last_open_request[3]["action_intent_digest"] is not None
    assert engine.last_open_request[3]["egress_intent_digest"] is not None


def test_create_confirmation_challenge_uses_confirmation_surface_projection(
    monkeypatch,
) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=_verified_report(),
    )
    surface = object()
    projected_payload = {
        "required": True,
        "available": True,
        "input_risk": RiskLevel.SENSITIVE,
        "path": RouteDecision.REDACT_FORWARD,
        "action_digest": "12" * 32,
        "action_summary": "surface summary",
        "display_hash": "34" * 32,
        "approval_generation": 12,
        "runtime_binding_hash": "56" * 32,
        "protected_compute_witness": None,
        "decision_binding": None,
        "decision_binding_digest": None,
        "intent_binding": None,
        "execution_binding": None,
        "execution_binding_digest": None,
        "intent_adjudication": None,
        "intent_adjudication_digest": None,
        "session_id": "surface-session",
        "capability": "surface-cap",
        "target": "surface-target",
        "attestation_state": AttestationState.MEASURED,
        "measurement": "78" * 32,
        "evidence_type": "surface-quote",
    }

    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    def fake_surface_from_context(context):
        assert context.session_id == "session-1"
        return surface

    def fake_challenge_payload_from_surface(*args, **kwargs):
        assert args == (surface,)
        assert kwargs == {
            "input_risk": RiskLevel.SENSITIVE,
            "path": RouteDecision.REDACT_FORWARD,
        }
        return projected_payload

    monkeypatch.setattr(
        confirmation,
        "confirmation_surface_from_context",
        fake_surface_from_context,
    )
    monkeypatch.setattr(
        confirmation,
        "challenge_result_payload_from_surface",
        fake_challenge_payload_from_surface,
    )

    response = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )

    assert response == confirmation.ConfirmationChallengeResult(**projected_payload)


def test_create_confirmation_challenge_uses_engine_trusted_intent_material(monkeypatch) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
    )
    trusted_intent_adjudication = IntentAdjudication(
        action_type="prepare_external_approval_summary",
        subject="trusted-side normalized subject",
        egress_channel=EgressChannel.PUBLIC_CLOUD_MODEL,
        data_sensitivity=IntentDataSensitivity.DECLARED,
        data_label_count=1,
        reason_codes=(
            IntentAdjudicationReason.NON_LOCAL_EGRESS,
            IntentAdjudicationReason.DECLARED_DATA_LABELS,
        ),
        intent_risk=RiskLevel.SENSITIVE,
    )
    trusted_intent_material = TrustedIntentMaterial(
        intent_binding=IntentBinding(
            source=IntentSource.PROVIDED,
            action_intent_summary="trusted summary from secure world",
            action_intent_digest="ab" * 32,
            egress_intent_digest="cd" * 32,
        ),
        intent_adjudication=trusted_intent_adjudication,
        intent_adjudication_digest=build_intent_adjudication_digest(trusted_intent_adjudication),
    )
    engine = FakeEngine(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.REDACT_FORWARD,
        report=_verified_report(),
        supports_trusted_intent_evaluation=True,
        trusted_intent_material=trusted_intent_material,
        supports_trusted_confirmation_material=True,
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    response = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    expected_decision_binding = confirmation.build_decision_binding(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        "llm.generate",
        RouteDecision.REDACT_FORWARD,
        RiskSource.RULES_AND_ACTION_INTENT,
        settings.endpoint_trust_level,
    )

    assert response.required is True
    assert response.available is True
    assert response.action_summary == "trusted summary from secure world"
    assert response.intent_binding == trusted_intent_material.intent_binding
    assert response.intent_adjudication == trusted_intent_material.intent_adjudication
    assert response.intent_adjudication_digest == trusted_intent_material.intent_adjudication_digest
    assert response.display_hash == confirmation.build_display_hash(
        "trusted summary from secure world"
    )
    assert response.decision_binding == expected_decision_binding
    assert response.decision_binding_digest == build_decision_binding_digest(
        expected_decision_binding
    )
    assert engine.last_open_request is not None
    assert engine.last_open_request[3]["action_summary"] is None
    assert engine.last_open_request[3]["action_intent_digest"] is None
    assert engine.last_open_request[3]["egress_intent_digest"] is None
    assert engine.last_open_request[3]["decision_binding"] == expected_decision_binding
    assert engine.last_open_request[3]["decision_binding_digest"] == (
        build_decision_binding_digest(expected_decision_binding)
    )
    assert engine.last_open_request[3]["action_intent"] == CANONICAL_HIGH_RISK_ACTION_INTENT


def test_create_confirmation_challenge_binds_decision_measurements_in_action_digest(
    monkeypatch,
) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        confirmation_target="llm.generate",
    )
    runtime_status = SecureInferenceStatus(
        ready=True,
        generation=4,
        binding_hash="de" * 32,
        encoder_measurement="11" * 32,
        head_measurement="22" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        storage_state="ready",
        storage_reason="none",
        attested_consistent=True,
    )
    expected_execution_binding = ExecutionBinding(
        mode=ExecutionMode.SHARED_BUFFER_INFERENCE,
        runtime_generation=9,
        runtime_binding_hash="de" * 32,
        encoder_measurement="55" * 32,
        head_measurement="66" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        buffer_epoch=6,
    )
    decision = SecureInferenceDecision(
        risk_level=RiskLevel.SENSITIVE,
        sensitive_score=0.97,
        measurement="77" * 32,
        encoder_measurement="55" * 32,
        head_measurement="66" * 32,
        generation=9,
        buffer_epoch=6,
        execution_binding=expected_execution_binding,
        execution_binding_digest=build_execution_binding_digest(expected_execution_binding),
        execution_input_hash="12" * 32,
        execution_proof="34" * 32,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.REDACT_FORWARD,
        report=_verified_report(),
        supports_secure_inference=True,
        supports_trusted_confirmation_material=True,
        secure_status=runtime_status,
        secure_decision=decision,
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    response = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )

    expected_witness = ProtectedComputeWitness(
        input_origin=ExecutionInputOrigin.SHARED_BUFFER,
        runtime_generation=9,
        runtime_binding_hash="de" * 32,
        encoder_measurement="55" * 32,
        head_measurement="66" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        buffer_epoch=6,
    )
    legacy_witness = ProtectedComputeWitness(
        input_origin=ExecutionInputOrigin.SHARED_BUFFER,
        runtime_generation=4,
        runtime_binding_hash="de" * 32,
        encoder_measurement="11" * 32,
        head_measurement="22" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        buffer_epoch=6,
    )
    expected_decision_binding = confirmation.build_decision_binding(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        response.target or settings.confirmation_target,
        response.path,
        RiskSource.RULES_SECURE_HEAD_AND_ACTION_INTENT,
        EndpointTrustLevel.PUBLIC_CLOUD,
    )
    expected_digest = confirmation.build_action_digest(
        expected_decision_binding,
        display_hash=response.display_hash,
        protected_compute_witness=expected_witness,
        intent_binding=response.intent_binding,
        decision_binding_digest=confirmation.build_decision_binding_digest(
            expected_decision_binding
        ),
        execution_binding_digest=confirmation.build_execution_binding_digest(
            expected_execution_binding
        ),
        execution_lineage_digest=_TEST_EXECUTION_LINEAGE_DIGEST,
        intent_adjudication_digest=response.intent_adjudication_digest,
    )
    legacy_digest = confirmation.build_action_digest(
        expected_decision_binding,
        display_hash=response.display_hash,
        protected_compute_witness=legacy_witness,
        intent_binding=response.intent_binding,
        decision_binding_digest=confirmation.build_decision_binding_digest(
            expected_decision_binding
        ),
        intent_adjudication_digest=response.intent_adjudication_digest,
    )

    assert response.required is True
    assert response.available is True
    assert response.approval_generation == 4
    assert response.runtime_binding_hash == "de" * 32
    assert response.protected_compute_witness == expected_witness
    assert response.decision_binding == expected_decision_binding
    assert response.decision_binding_digest == confirmation.build_decision_binding_digest(
        expected_decision_binding
    )
    assert response.protected_compute_witness.input_origin == ExecutionInputOrigin.SHARED_BUFFER
    assert response.execution_binding == expected_execution_binding
    assert response.execution_binding.input_origin == ExecutionInputOrigin.SHARED_BUFFER
    assert response.execution_binding.protected_components == ("risk_head",)
    assert response.execution_binding_digest == confirmation.build_execution_binding_digest(
        expected_execution_binding
    )
    assert response.intent_adjudication == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION
    assert (
        response.intent_adjudication_digest == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST
    )
    assert response.action_digest == expected_digest
    assert response.action_digest != legacy_digest
    assert engine.last_open_request is not None
    assert engine.last_open_request[3]["decision_binding"] == expected_decision_binding
    assert engine.last_open_request[3]["decision_binding_digest"] == (
        confirmation.build_decision_binding_digest(expected_decision_binding)
    )
    assert engine.last_open_request[3][
        "execution_binding_digest"
    ] == confirmation.build_execution_binding_digest(expected_execution_binding)
    assert engine.last_open_request[3]["execution_input_hash"] == "12" * 32
    assert engine.last_open_request[3]["execution_proof"] == "34" * 32


@pytest.mark.parametrize(
    ("report_state", "report_message"),
    [
        (AttestationState.MEASURED, "measurement available"),
        (AttestationState.FAILED, "TEE attestation signature verification failed"),
    ],
)
def test_create_confirmation_challenge_allows_unverified_attestation_when_verification_disabled(
    monkeypatch,
    report_state: AttestationState,
    report_message: str,
) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        ta_require_attestation_verification=False,
    )
    report = AttestationReport(
        state=report_state,
        measurement="ab" * 32,
        evidence_type="ed25519-local-quote",
        message=report_message,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=report,
        secure_status=SecureInferenceStatus(
            ready=True,
            generation=7,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
            attested_consistent=True,
        ),
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    response = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    expected_decision_binding = confirmation.build_decision_binding(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings.confirmation_target,
        response.path,
        RiskSource.RULES,
        EndpointTrustLevel.PUBLIC_CLOUD,
    )

    assert response.required is True
    assert response.available is True
    assert response.attestation_state == report_state
    assert response.runtime_binding_hash == "de" * 32
    assert response.protected_compute_witness is not None
    assert response.protected_compute_witness.runtime_generation == 7
    assert response.decision_binding == expected_decision_binding
    assert response.decision_binding_digest == confirmation.build_decision_binding_digest(
        expected_decision_binding
    )
    assert response.execution_binding is not None
    assert response.execution_binding.mode == ExecutionMode.APPROVAL_ONLY
    assert response.execution_binding.runtime_binding_hash == "de" * 32
    assert response.execution_binding_digest is not None
    assert response.intent_adjudication == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION
    assert (
        response.intent_adjudication_digest == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST
    )


def test_create_confirmation_challenge_fails_closed_when_runtime_storage_not_ready(
    monkeypatch,
) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=_verified_report(),
        secure_status=SecureInferenceStatus(
            ready=False,
            generation=6,
            binding_hash="ef" * 32,
            storage_state="degraded",
            storage_reason="rollback_detected",
            message="Protected secure inference pipeline is not ready (rollback_detected)",
        ),
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    with pytest.raises(
        confirmation.SecureInferenceUnavailableError,
        match="secure runtime storage ready",
    ):
        confirmation.create_confirmation_challenge(
            CANONICAL_HIGH_RISK_ACTION_PROMPT,
            CANONICAL_HIGH_RISK_ACTION_MODEL,
            settings,
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        )


def test_open_confirmation_context_matches_challenge_material(monkeypatch) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        confirmation_target="llm.generate",
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=_verified_report(),
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    evaluation = confirmation.evaluate_policy(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        settings,
        engine,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    context = confirmation.open_confirmation_context(
        engine,
        "req-ctx",
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        evaluation,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    challenge = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )

    assert context.target == challenge.target
    assert context.action_digest == challenge.action_digest
    assert context.action_summary == challenge.action_summary
    assert context.display_hash == challenge.display_hash
    assert context.approval_generation == challenge.approval_generation
    assert context.runtime_binding_hash == challenge.runtime_binding_hash
    assert context.protected_compute_witness == challenge.protected_compute_witness
    assert context.decision_binding == challenge.decision_binding
    assert context.decision_binding_digest == challenge.decision_binding_digest
    assert context.intent_binding == challenge.intent_binding
    assert context.execution_binding == challenge.execution_binding
    assert context.execution_binding_digest == challenge.execution_binding_digest
    assert context.intent_adjudication == challenge.intent_adjudication
    assert context.intent_adjudication_digest == challenge.intent_adjudication_digest


def test_open_confirmation_context_rejects_mismatched_session_measurement(monkeypatch) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        confirmation_target="llm.generate",
    )
    report = _verified_report()
    session = ConfirmationSession(
        session_id="session-ctx",
        capability="cap-ctx",
        target="llm.generate",
        rights=("confirm", "invoke"),
        measurement="ef" * 32,
        attestation=report,
        runtime_binding_hash="de" * 32,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=report,
        session=session,
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    evaluation = confirmation.evaluate_policy(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        settings,
        engine,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )

    with pytest.raises(
        RuntimeError,
        match="Session measurement does not match bound attestation evidence",
    ):
        confirmation.open_confirmation_context(
            engine,
            "req-ctx",
            CANONICAL_HIGH_RISK_ACTION_PROMPT,
            CANONICAL_HIGH_RISK_ACTION_MODEL,
            evaluation,
            settings,
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        )


def test_resolve_confirmation_replay_uses_ta_derived_confirmation_material(monkeypatch) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=_verified_report(),
        supports_trusted_confirmation_material=True,
        issued_proof="confirm-proof",
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    evaluation = confirmation.evaluate_policy(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        settings,
        engine,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    challenge = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    resolution = resolve_confirmation(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        "req-replay",
        evaluation,
        engine,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        session_id=challenge.session_id,
        capability=challenge.capability,
        confirmation_token="confirm-proof",  # noqa: S106
    )
    expected_decision_binding = confirmation.build_decision_binding(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings.confirmation_target,
        evaluation.route,
        evaluation.risk_source,
        EndpointTrustLevel.PUBLIC_CLOUD,
    )

    assert resolution.confirmation_bound is True
    assert resolution.confirmation_display_bound is True
    assert resolution.confirmation_context is not None
    assert engine.last_derived_material_request is not None
    assert engine.last_derived_material_request[0] == settings.confirmation_target
    assert engine.last_derived_material_request[1] == "de" * 32
    assert engine.last_derived_material_request[2] == expected_decision_binding
    assert engine.last_derived_material_request[3] == build_decision_binding_digest(
        expected_decision_binding
    )
    assert engine.last_derived_material_request[4] == CANONICAL_HIGH_RISK_ACTION_INTENT
    assert engine.last_derived_material_request[5] is not None
    assert challenge.execution_binding is not None
    assert engine.last_derived_material_request[6] == build_execution_binding_digest(
        challenge.execution_binding
    )
    assert engine.last_derived_material_request[7] is None
    assert engine.last_derived_material_request[8] is None
    assert resolution.confirmation_context.action_digest == challenge.action_digest
    assert resolution.confirmation_context.action_summary == challenge.action_summary
    assert resolution.confirmation_context.display_hash == challenge.display_hash
    assert resolution.confirmation_context.decision_binding == challenge.decision_binding
    assert (
        resolution.confirmation_context.decision_binding_digest == challenge.decision_binding_digest
    )


def test_resolve_confirmation_replay_rejects_canonical_overbudget_model(monkeypatch) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=_verified_report(),
        supports_trusted_confirmation_material=True,
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    evaluation = confirmation.evaluate_policy(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        settings,
        engine,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )

    with pytest.raises(
        ConfirmationInputContractError,
        match="canonical decision_binding JSON budget",
    ):
        resolve_confirmation(
            CANONICAL_HIGH_RISK_ACTION_PROMPT,
            '"' * 256,
            settings,
            "req-replay",
            evaluation,
            engine,
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
            session_id="session-1",
            capability="cap-1",
            confirmation_token="confirm-proof",  # noqa: S106
        )

    assert engine.last_derived_material_request is None
    assert engine.last_verify_request is None


def test_resolve_confirmation_replay_rejects_inconsistent_derived_decision_binding_digest(
    monkeypatch,
) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=_verified_report(),
        supports_trusted_confirmation_material=True,
        issued_proof="confirm-proof",
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    evaluation = confirmation.evaluate_policy(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        settings,
        engine,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    challenge = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    decision_binding = confirmation.build_decision_binding(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings.confirmation_target,
        evaluation.route,
        evaluation.risk_source,
        EndpointTrustLevel.PUBLIC_CLOUD,
    )
    trusted_intent_material = build_trusted_intent_material(CANONICAL_HIGH_RISK_ACTION_INTENT)
    assert challenge.execution_binding is not None
    inconsistent_material = DerivedConfirmationMaterial(
        action_digest=challenge.action_digest or "ab" * 32,
        action_summary=trusted_intent_material.intent_binding.action_intent_summary,
        display_hash=confirmation.build_display_hash(
            trusted_intent_material.intent_binding.action_intent_summary
        ),
        decision_binding=decision_binding,
        decision_binding_digest="ff" * 32,
        intent_binding=trusted_intent_material.intent_binding,
        intent_adjudication=trusted_intent_material.intent_adjudication,
        intent_adjudication_digest=trusted_intent_material.intent_adjudication_digest,
        execution_binding=challenge.execution_binding,
        execution_binding_digest=challenge.execution_binding_digest,
    )
    engine.derive_confirmation_material = lambda *args, **kwargs: inconsistent_material

    with pytest.raises(RuntimeError, match="decision binding digest"):
        resolve_confirmation(
            CANONICAL_HIGH_RISK_ACTION_PROMPT,
            CANONICAL_HIGH_RISK_ACTION_MODEL,
            settings,
            "req-replay",
            evaluation,
            engine,
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
            session_id=challenge.session_id,
            capability=challenge.capability,
            confirmation_token="confirm-proof",  # noqa: S106
        )


def test_resolve_confirmation_replay_keeps_verified_runtime_fields_while_using_ta_witness(
    monkeypatch,
) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=_verified_report(),
        supports_trusted_confirmation_material=True,
        issued_proof="confirm-proof",
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    evaluation = confirmation.evaluate_policy(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        settings,
        engine,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    challenge = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    engine.confirmation_runtime_evidence = ConfirmationRuntimeEvidence(
        attestation_state=AttestationState.MEASURED,
        runtime_binding_hash=evaluation.runtime_binding_hash or "de" * 32,
        measurement="ef" * 32,
        evidence_type="bound-runtime-quote",
    )
    decision_binding = confirmation.build_decision_binding(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings.confirmation_target,
        evaluation.route,
        evaluation.risk_source,
        EndpointTrustLevel.PUBLIC_CLOUD,
    )
    trusted_intent_material = build_trusted_intent_material(CANONICAL_HIGH_RISK_ACTION_INTENT)
    divergent_execution_binding = ExecutionBinding(
        mode=ExecutionMode.APPROVAL_ONLY,
        runtime_generation=9,
        runtime_binding_hash="aa" * 32,
        encoder_measurement="11" * 32,
        head_measurement="22" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
    )
    action_summary = trusted_intent_material.intent_binding.action_intent_summary
    execution_binding_digest = build_execution_binding_digest(divergent_execution_binding)
    action_digest = confirmation.build_action_digest(
        decision_binding,
        display_hash=confirmation.build_display_hash(action_summary),
        runtime_binding_hash=evaluation.runtime_binding_hash,
        protected_compute_witness=ProtectedComputeWitness.from_execution_binding(
            divergent_execution_binding
        ),
        intent_binding=trusted_intent_material.intent_binding,
        decision_binding_digest=build_decision_binding_digest(decision_binding),
        execution_binding_digest=execution_binding_digest,
        intent_adjudication_digest=trusted_intent_material.intent_adjudication_digest,
    )
    engine.derive_confirmation_material = lambda *args, **kwargs: DerivedConfirmationMaterial(
        action_digest=action_digest,
        action_summary=action_summary,
        display_hash=confirmation.build_display_hash(action_summary),
        decision_binding=decision_binding,
        decision_binding_digest=build_decision_binding_digest(decision_binding),
        intent_binding=trusted_intent_material.intent_binding,
        intent_adjudication=trusted_intent_material.intent_adjudication,
        intent_adjudication_digest=trusted_intent_material.intent_adjudication_digest,
        execution_binding=divergent_execution_binding,
        execution_binding_digest=execution_binding_digest,
    )

    resolution = resolve_confirmation(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        "req-replay",
        evaluation,
        engine,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        session_id=challenge.session_id,
        capability=challenge.capability,
        confirmation_token="confirm-proof",  # noqa: S106
    )

    assert resolution.confirmation_context is not None
    assert resolution.confirmation_context.execution_binding == divergent_execution_binding
    assert resolution.confirmation_context.protected_compute_witness is not None
    assert (
        resolution.confirmation_context.protected_compute_witness.runtime_binding_hash
        == divergent_execution_binding.runtime_binding_hash
    )
    assert (
        resolution.confirmation_context.protected_compute_witness.runtime_generation
        == divergent_execution_binding.runtime_generation
    )
    assert resolution.confirmation_context.attestation_state == AttestationState.MEASURED
    assert resolution.confirmation_context.measurement == "ef" * 32
    assert resolution.confirmation_context.evidence_type == "bound-runtime-quote"
    assert resolution.confirmation_context.approval_generation == evaluation.approval_generation
    assert resolution.confirmation_context.runtime_binding_hash == evaluation.runtime_binding_hash
    assert engine.last_verify_request is not None
    assert resolution.confirmation_context.runtime_binding_hash == engine.last_verify_request[5]
    assert engine.last_confirmation_runtime_evidence_request == evaluation.runtime_binding_hash


def test_resolve_confirmation_replay_rejects_mismatched_confirmation_runtime_evidence(
    monkeypatch,
) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=_verified_report(),
        supports_trusted_confirmation_material=True,
        issued_proof="confirm-proof",
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    evaluation = confirmation.evaluate_policy(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        settings,
        engine,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    challenge = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    engine.confirmation_runtime_evidence = ConfirmationRuntimeEvidence(
        attestation_state=AttestationState.VERIFIED,
        runtime_binding_hash="ff" * 32,
        measurement="ef" * 32,
        evidence_type="bound-runtime-quote",
    )

    with pytest.raises(
        RuntimeError,
        match="Confirmation runtime evidence does not match verified runtime binding hash",
    ):
        resolve_confirmation(
            CANONICAL_HIGH_RISK_ACTION_PROMPT,
            CANONICAL_HIGH_RISK_ACTION_MODEL,
            settings,
            "req-replay",
            evaluation,
            engine,
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
            session_id=challenge.session_id,
            capability=challenge.capability,
            confirmation_token="confirm-proof",  # noqa: S106
        )

    assert engine.last_verify_request is not None
    assert engine.last_confirmation_runtime_evidence_request == evaluation.runtime_binding_hash


def test_resolve_confirmation_replay_rejects_derived_execution_binding_not_bound_in_action_digest(
    monkeypatch,
) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=_verified_report(),
        supports_trusted_confirmation_material=True,
        issued_proof="confirm-proof",
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    evaluation = confirmation.evaluate_policy(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        settings,
        engine,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    challenge = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    decision_binding = confirmation.build_decision_binding(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings.confirmation_target,
        evaluation.route,
        evaluation.risk_source,
        EndpointTrustLevel.PUBLIC_CLOUD,
    )
    trusted_intent_material = build_trusted_intent_material(CANONICAL_HIGH_RISK_ACTION_INTENT)
    divergent_execution_binding = ExecutionBinding(
        mode=ExecutionMode.APPROVAL_ONLY,
        runtime_generation=9,
        runtime_binding_hash="aa" * 32,
        encoder_measurement="11" * 32,
        head_measurement="22" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
    )
    action_summary = trusted_intent_material.intent_binding.action_intent_summary
    engine.derive_confirmation_material = lambda *args, **kwargs: DerivedConfirmationMaterial(
        action_digest=challenge.action_digest or "ab" * 32,
        action_summary=action_summary,
        display_hash=confirmation.build_display_hash(action_summary),
        decision_binding=decision_binding,
        decision_binding_digest=build_decision_binding_digest(decision_binding),
        intent_binding=trusted_intent_material.intent_binding,
        intent_adjudication=trusted_intent_material.intent_adjudication,
        intent_adjudication_digest=trusted_intent_material.intent_adjudication_digest,
        execution_binding=divergent_execution_binding,
        execution_binding_digest=build_execution_binding_digest(divergent_execution_binding),
    )

    with pytest.raises(RuntimeError, match="action digest"):
        resolve_confirmation(
            CANONICAL_HIGH_RISK_ACTION_PROMPT,
            CANONICAL_HIGH_RISK_ACTION_MODEL,
            settings,
            "req-replay",
            evaluation,
            engine,
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
            session_id=challenge.session_id,
            capability=challenge.capability,
            confirmation_token="confirm-proof",  # noqa: S106
        )
    assert engine.last_verify_request is None


def test_canonical_challenge_and_approval_share_material(monkeypatch) -> None:
    settings = _settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        report=_verified_report(),
        issued_proof="tx-proof",
        supports_trusted_confirmation_material=True,
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    challenge = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    approved = confirmation.approve_confirmation(
        challenge.session_id or "session-1",
        challenge.capability or "cap-1",
        challenge.action_digest or "digest-1",
        challenge.action_summary or CANONICAL_HIGH_RISK_ACTION_SUMMARY,
        challenge.display_hash or CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
        challenge.approval_generation,
        challenge.runtime_binding_hash or "de" * 32,
        settings,
        intent_binding=challenge.intent_binding,
    )

    assert challenge.action_summary == CANONICAL_HIGH_RISK_ACTION_SUMMARY
    assert approved.display_hash == challenge.display_hash
    assert approved.approval_generation == challenge.approval_generation
    assert approved.runtime_binding_hash == challenge.runtime_binding_hash
    assert approved.protected_compute_witness is not None
    assert approved.protected_compute_witness.runtime_generation == challenge.approval_generation
    assert approved.protected_compute_witness.runtime_binding_hash == challenge.runtime_binding_hash
    assert approved.decision_binding == challenge.decision_binding
    assert approved.decision_binding_digest == challenge.decision_binding_digest
    assert approved.intent_binding == challenge.intent_binding
    assert challenge.execution_binding is not None
    assert approved.execution_binding == challenge.execution_binding
    assert approved.execution_binding.protected_components == ()
    assert approved.execution_binding_digest == challenge.execution_binding_digest
    assert engine.last_issue_request is not None
    assert engine.last_open_request is not None
    assert engine.last_issue_request[3] == challenge.action_summary
    assert engine.last_issue_request[4] == challenge.display_hash
    assert engine.last_issue_request[5] == challenge.runtime_binding_hash
    assert engine.last_issue_request[6] == challenge.intent_binding.action_intent_digest
    assert engine.last_issue_request[7] == challenge.intent_binding.egress_intent_digest
    open_request_payload = engine.last_open_request[3]
    expected_execution_binding_digest = build_execution_binding_digest(challenge.execution_binding)
    assert open_request_payload["decision_binding"] == challenge.decision_binding
    assert open_request_payload["decision_binding_digest"] == challenge.decision_binding_digest
    assert open_request_payload["execution_binding_digest"] == expected_execution_binding_digest


def test_shared_buffer_challenge_and_approval_share_ta_bound_execution_binding(monkeypatch) -> None:
    settings = Settings(
        require_trusted_confirmation=True,
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
    )
    runtime_status = SecureInferenceStatus(
        ready=True,
        generation=4,
        binding_hash="de" * 32,
        encoder_measurement="11" * 32,
        head_measurement="22" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        storage_state="ready",
        storage_reason="none",
        attested_consistent=True,
    )
    expected_execution_binding = ExecutionBinding(
        mode=ExecutionMode.SHARED_BUFFER_INFERENCE,
        runtime_generation=9,
        runtime_binding_hash="de" * 32,
        encoder_measurement="55" * 32,
        head_measurement="66" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        buffer_epoch=6,
    )
    decision = SecureInferenceDecision(
        risk_level=RiskLevel.SENSITIVE,
        sensitive_score=0.97,
        measurement="77" * 32,
        encoder_measurement="55" * 32,
        head_measurement="66" * 32,
        generation=9,
        buffer_epoch=6,
        execution_binding=expected_execution_binding,
        execution_binding_digest=build_execution_binding_digest(expected_execution_binding),
        execution_input_hash="12" * 32,
        execution_proof="34" * 32,
    )
    refreshed_report = AttestationReport(
        state=AttestationState.VERIFIED,
        measurement="88" * 32,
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
    session = ConfirmationSession(
        session_id="session-shared",
        capability="cap-shared",
        target="llm.generate",
        rights=("confirm", "invoke"),
        measurement=refreshed_report.measurement,
        attestation=refreshed_report,
        runtime_binding_hash="ef" * 32,
    )
    engine = FakeEngine(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.REDACT_FORWARD,
        report=refreshed_report,
        session=session,
        issued_proof="tx-proof",
        supports_secure_inference=True,
        supports_trusted_confirmation_material=True,
        secure_status=runtime_status,
        secure_decision=decision,
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    challenge = confirmation.create_confirmation_challenge(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    approved = confirmation.approve_confirmation(
        challenge.session_id or "session-1",
        challenge.capability or "cap-1",
        challenge.action_digest or "digest-1",
        challenge.action_summary or CANONICAL_HIGH_RISK_ACTION_SUMMARY,
        challenge.display_hash or CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
        challenge.approval_generation,
        challenge.runtime_binding_hash or "de" * 32,
        settings,
        intent_binding=challenge.intent_binding,
    )

    assert challenge.execution_binding is not None
    assert challenge.attestation_state == AttestationState.VERIFIED
    assert challenge.measurement == "88" * 32
    assert challenge.runtime_binding_hash == "ef" * 32
    assert challenge.protected_compute_witness is not None
    assert challenge.protected_compute_witness.runtime_binding_hash == "de" * 32
    assert challenge.execution_binding.mode == ExecutionMode.SHARED_BUFFER_INFERENCE
    assert challenge.execution_binding.protected_components == ("risk_head",)
    assert challenge.execution_binding.buffer_epoch == 6
    assert challenge.execution_binding.runtime_binding_hash == "de" * 32
    assert approved.decision_binding == challenge.decision_binding
    assert approved.decision_binding_digest == challenge.decision_binding_digest
    assert approved.attestation_state == AttestationState.VERIFIED
    assert approved.measurement == "88" * 32
    assert approved.runtime_binding_hash == "ef" * 32
    assert approved.execution_binding == challenge.execution_binding
    assert approved.execution_binding_digest == challenge.execution_binding_digest
    assert approved.protected_compute_witness is not None
    assert approved.protected_compute_witness.buffer_epoch == 6
    assert approved.protected_compute_witness.runtime_binding_hash == "de" * 32


def test_approve_confirmation_returns_token(monkeypatch) -> None:
    settings = _settings()
    engine = FakeEngine(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.FORWARD,
        issued_proof="issued-proof",
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    response = confirmation.approve_confirmation(
        "session-1",
        "cap-1",
        _approval_action_digest("ff" * 32),
        CANONICAL_HIGH_RISK_ACTION_SUMMARY,
        CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
        5,
        "ff" * 32,
        settings,
        intent_binding=confirmation.build_intent_binding(
            CANONICAL_HIGH_RISK_ACTION_SUMMARY,
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        ),
    )

    assert response.confirmation_token == "issued-proof"  # noqa: S105
    assert response.session_id == "session-1"
    assert response.display_hash == CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH
    assert response.attestation_state == AttestationState.MEASURED
    assert response.protected_compute_witness is not None
    assert response.protected_compute_witness.runtime_generation == 7
    assert response.protected_compute_witness.encoder_load_epoch == 3
    assert response.protected_compute_witness.head_load_epoch == 4
    assert response.execution_binding is not None
    assert response.execution_binding.mode == ExecutionMode.APPROVAL_ONLY
    assert response.execution_binding.protected_components == ()
    assert response.execution_binding.runtime_generation == 7
    assert response.execution_binding_digest is not None
    assert engine.last_confirmation_runtime_evidence_request == "ff" * 32
    assert engine.last_issue_request == (
        "session-1",
        "cap-1",
        _approval_action_digest("ff" * 32),
        CANONICAL_HIGH_RISK_ACTION_SUMMARY,
        CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
        "ff" * 32,
        confirmation.build_intent_binding(
            CANONICAL_HIGH_RISK_ACTION_SUMMARY,
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        ).action_intent_digest,
        confirmation.build_intent_binding(
            CANONICAL_HIGH_RISK_ACTION_SUMMARY,
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        ).egress_intent_digest,
    )


def test_approve_confirmation_uses_confirmation_surface_projection(monkeypatch) -> None:
    settings = _settings()
    engine = FakeEngine(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.FORWARD,
        issued_proof="issued-proof",
    )
    surface = object()
    projected_payload = {
        "session_id": "surface-session",
        "action_digest": "12" * 32,
        "display_hash": "34" * 32,
        "confirmation_token": "surface-proof",
        "attestation_state": AttestationState.VERIFIED,
        "measurement": "56" * 32,
        "approval_generation": 9,
        "runtime_binding_hash": "78" * 32,
        "protected_compute_witness": None,
        "decision_binding": None,
        "decision_binding_digest": None,
        "intent_binding": None,
        "execution_binding": None,
        "execution_binding_digest": None,
    }

    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    def fake_surface_from_context(context):
        assert context.session_id == "session-1"
        return surface

    def fake_approve_payload_from_surface(*args, **kwargs):
        assert args == (surface,)
        assert kwargs == {"confirmation_token": "issued-proof"}
        return projected_payload

    monkeypatch.setattr(
        confirmation,
        "confirmation_surface_from_context",
        fake_surface_from_context,
    )
    monkeypatch.setattr(
        confirmation,
        "approve_result_payload_from_surface",
        fake_approve_payload_from_surface,
    )

    response = confirmation.approve_confirmation(
        "session-1",
        "cap-1",
        _approval_action_digest("ff" * 32),
        CANONICAL_HIGH_RISK_ACTION_SUMMARY,
        CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
        5,
        "ff" * 32,
        settings,
        intent_binding=confirmation.build_intent_binding(
            CANONICAL_HIGH_RISK_ACTION_SUMMARY,
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        ),
    )

    assert response == confirmation.ConfirmationApproveResult(**projected_payload)


def test_approve_confirmation_uses_bound_runtime_evidence(monkeypatch) -> None:
    settings = _settings()
    report = AttestationReport(
        state=AttestationState.VERIFIED,
        measurement="ab" * 32,
        evidence_type="stale-cache-quote",
        message="verified",
    )
    engine = FakeEngine(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.FORWARD,
        report=report,
        issued_proof="issued-proof",
    )
    engine.confirmation_runtime_evidence = ConfirmationRuntimeEvidence(
        attestation_state=AttestationState.MEASURED,
        runtime_binding_hash="ff" * 32,
        measurement="cd" * 32,
        evidence_type="bound-runtime-quote",
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    response = confirmation.approve_confirmation(
        "session-1",
        "cap-1",
        _approval_action_digest("ff" * 32),
        CANONICAL_HIGH_RISK_ACTION_SUMMARY,
        CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
        5,
        "ff" * 32,
        settings,
        intent_binding=confirmation.build_intent_binding(
            CANONICAL_HIGH_RISK_ACTION_SUMMARY,
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        ),
    )

    assert response.attestation_state == AttestationState.MEASURED
    assert response.measurement == "cd" * 32
    assert response.runtime_binding_hash == "ff" * 32
    assert response.measurement != report.measurement
    assert engine.last_confirmation_runtime_evidence_request == "ff" * 32


def test_approve_confirmation_rejects_mismatched_runtime_evidence(monkeypatch) -> None:
    settings = _settings()
    engine = FakeEngine(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.FORWARD,
        issued_proof="issued-proof",
    )
    engine.confirmation_runtime_evidence = ConfirmationRuntimeEvidence(
        attestation_state=AttestationState.MEASURED,
        runtime_binding_hash="ee" * 32,
        measurement="cd" * 32,
        evidence_type="bound-runtime-quote",
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    with pytest.raises(
        RuntimeError,
        match="Confirmation runtime evidence does not match approved runtime binding hash",
    ):
        confirmation.approve_confirmation(
            "session-1",
            "cap-1",
            _approval_action_digest("ff" * 32),
            CANONICAL_HIGH_RISK_ACTION_SUMMARY,
            CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
            5,
            "ff" * 32,
            settings,
            intent_binding=confirmation.build_intent_binding(
                CANONICAL_HIGH_RISK_ACTION_SUMMARY,
                action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
            ),
        )


def test_approve_confirmation_rejects_mismatched_display_hash(monkeypatch) -> None:
    settings = _settings()
    engine = FakeEngine(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.FORWARD,
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    with pytest.raises(RuntimeError, match="display_hash does not match"):
        confirmation.approve_confirmation(
            "session-1",
            "cap-1",
            "digest-1",
            "summary-1",
            "00" * 32,
            1,
            "ff" * 32,
            settings,
        )


def test_approve_confirmation_rejects_mismatched_intent_binding_summary(monkeypatch) -> None:
    settings = _settings()
    engine = FakeEngine(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.FORWARD,
    )
    monkeypatch.setattr(confirmation, "get_engine", lambda _: engine)

    with pytest.raises(RuntimeError, match=r"intent_binding\.action_intent_summary"):
        confirmation.approve_confirmation(
            "session-1",
            "cap-1",
            "digest-1",
            CANONICAL_HIGH_RISK_ACTION_SUMMARY,
            CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
            1,
            "ff" * 32,
            settings,
            intent_binding=confirmation.build_intent_binding(
                "summary-1",
                action_intent=None,
            ),
        )


def test_build_action_digest_binds_runtime_binding_hash() -> None:
    witness = ProtectedComputeWitness(
        input_origin=ExecutionInputOrigin.SHARED_BUFFER,
        runtime_generation=7,
        runtime_binding_hash="dd" * 32,
        encoder_measurement="cc" * 32,
        head_measurement="aa" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        buffer_epoch=5,
    )
    decision_binding_a = confirmation.build_decision_binding(
        "prompt",
        "qwen",
        "llm.generate",
        RouteDecision.REDACT_FORWARD,
        RiskSource.RULES,
        EndpointTrustLevel.PUBLIC_CLOUD,
    )
    decision_binding_b = confirmation.build_decision_binding(
        "prompt",
        "qwen",
        "llm.generate",
        RouteDecision.REDACT_FORWARD,
        RiskSource.RULES_AND_SECURE_HEAD,
        EndpointTrustLevel.PUBLIC_CLOUD,
    )

    digest_a = confirmation.build_action_digest(
        decision_binding_a,
    )
    digest_b = confirmation.build_action_digest(
        decision_binding_b,
        display_hash="bb" * 32,
        protected_compute_witness=witness,
    )

    assert digest_a != digest_b


def test_build_action_digest_binds_intent_adjudication_digest() -> None:
    intent_binding = confirmation.build_intent_binding(
        CANONICAL_HIGH_RISK_ACTION_SUMMARY,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )

    digest_without_adjudication = confirmation.build_action_digest(
        CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
        display_hash=CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
        intent_binding=intent_binding,
    )
    digest_with_adjudication = confirmation.build_action_digest(
        CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
        display_hash=CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
        intent_binding=intent_binding,
        intent_adjudication_digest=CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST,
    )

    assert digest_with_adjudication != digest_without_adjudication


def test_build_action_digest_binds_execution_binding_digest() -> None:
    witness = ProtectedComputeWitness(
        input_origin=ExecutionInputOrigin.SHARED_BUFFER,
        runtime_generation=7,
        runtime_binding_hash="dd" * 32,
        encoder_measurement="cc" * 32,
        head_measurement="aa" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        buffer_epoch=5,
    )
    execution_binding = ExecutionBinding(
        mode=ExecutionMode.SHARED_BUFFER_INFERENCE,
        runtime_generation=7,
        runtime_binding_hash="dd" * 32,
        encoder_measurement="cc" * 32,
        head_measurement="aa" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        buffer_epoch=5,
    )
    decision_binding = confirmation.build_decision_binding(
        "prompt",
        "qwen",
        "llm.generate",
        RouteDecision.REDACT_FORWARD,
        RiskSource.RULES_AND_SECURE_HEAD,
        EndpointTrustLevel.PUBLIC_CLOUD,
    )

    digest_without_execution_binding = confirmation.build_action_digest(
        decision_binding,
        display_hash="bb" * 32,
        protected_compute_witness=witness,
    )
    digest_with_execution_binding = confirmation.build_action_digest(
        decision_binding,
        display_hash="bb" * 32,
        protected_compute_witness=witness,
        execution_binding_digest=confirmation.build_execution_binding_digest(execution_binding),
    )

    assert digest_with_execution_binding != digest_without_execution_binding


def test_build_action_digest_binds_execution_lineage_digest() -> None:
    intent_binding = confirmation.build_intent_binding(
        CANONICAL_HIGH_RISK_ACTION_SUMMARY,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    decision_binding = confirmation.build_decision_binding(
        "prompt",
        "qwen",
        "llm.generate",
        RouteDecision.REDACT_FORWARD,
        RiskSource.RULES_AND_SECURE_HEAD,
        EndpointTrustLevel.PUBLIC_CLOUD,
    )

    digest_without_execution_lineage = confirmation.build_action_digest(
        decision_binding,
        display_hash="bb" * 32,
        runtime_binding_hash="ee" * 32,
        intent_binding=intent_binding,
        execution_binding_digest="aa" * 32,
        intent_adjudication_digest=CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST,
    )
    digest_with_execution_lineage = confirmation.build_action_digest(
        decision_binding,
        display_hash="bb" * 32,
        runtime_binding_hash="ee" * 32,
        intent_binding=intent_binding,
        execution_binding_digest="aa" * 32,
        execution_lineage_digest="78" * 32,
        intent_adjudication_digest=CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST,
    )

    assert digest_with_execution_lineage != digest_without_execution_lineage


def test_build_action_digest_uses_explicit_runtime_binding_hash_over_execution_binding() -> None:
    witness = ProtectedComputeWitness(
        input_origin=ExecutionInputOrigin.SHARED_BUFFER,
        runtime_generation=7,
        runtime_binding_hash="dd" * 32,
        encoder_measurement="cc" * 32,
        head_measurement="aa" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        buffer_epoch=5,
    )
    decision_binding = confirmation.build_decision_binding(
        "prompt",
        "qwen",
        "llm.generate",
        RouteDecision.REDACT_FORWARD,
        RiskSource.RULES_AND_SECURE_HEAD,
        EndpointTrustLevel.PUBLIC_CLOUD,
    )

    digest_from_witness = confirmation.build_action_digest(
        decision_binding,
        display_hash="bb" * 32,
        protected_compute_witness=witness,
    )
    digest_with_verified_runtime = confirmation.build_action_digest(
        decision_binding,
        display_hash="bb" * 32,
        runtime_binding_hash="ee" * 32,
        protected_compute_witness=witness,
    )

    assert digest_with_verified_runtime != digest_from_witness


def test_build_action_digest_matches_ta_payload_order() -> None:
    intent_binding = confirmation.build_intent_binding(
        CANONICAL_HIGH_RISK_ACTION_SUMMARY,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    digest = confirmation.build_action_digest(
        CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
        display_hash=CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
        runtime_binding_hash="ee" * 32,
        intent_binding=intent_binding,
        execution_binding_digest="aa" * 32,
        execution_lineage_digest="78" * 32,
        intent_adjudication_digest=CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST,
    )
    payload = {
        "action_intent_digest": intent_binding.action_intent_digest,
        "display_hash": CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
        "egress_intent_digest": intent_binding.egress_intent_digest,
        "execution_binding_digest": "aa" * 32,
        "execution_lineage_digest": "78" * 32,
        "decision_binding_digest": build_decision_binding_digest(
            CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING
        ),
        "intent_adjudication_digest": CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST,
        "runtime_binding_hash": "ee" * 32,
    }
    ta_order_digest = hashlib.sha256(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    sorted_digest = hashlib.sha256(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode(
            "utf-8"
        )
    ).hexdigest()

    assert digest == ta_order_digest
    assert digest != sorted_digest


def test_confirmation_material_from_derived_requires_shared_buffer_execution_lineage() -> None:
    intent_binding = confirmation.build_intent_binding(
        CANONICAL_HIGH_RISK_ACTION_SUMMARY,
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    execution_binding = ExecutionBinding(
        mode=ExecutionMode.SHARED_BUFFER_INFERENCE,
        runtime_generation=7,
        runtime_binding_hash="ee" * 32,
        encoder_measurement="11" * 32,
        head_measurement="22" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        buffer_epoch=6,
    )
    action_digest = confirmation.build_action_digest(
        CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
        display_hash=CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
        runtime_binding_hash="ee" * 32,
        protected_compute_witness=ProtectedComputeWitness.from_execution_binding(execution_binding),
        intent_binding=intent_binding,
        decision_binding_digest=build_decision_binding_digest(
            CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING
        ),
        execution_binding_digest=build_execution_binding_digest(execution_binding),
        intent_adjudication_digest=CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST,
    )

    with pytest.raises(RuntimeError, match="execution lineage"):
        confirmation_material_from_derived(
            "llm.generate",
            action_digest,
            CANONICAL_HIGH_RISK_ACTION_SUMMARY,
            CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH,
            CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING,
            build_decision_binding_digest(CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING),
            intent_binding,
            runtime_binding_hash="ee" * 32,
            execution_binding=execution_binding,
            execution_binding_digest=build_execution_binding_digest(execution_binding),
            intent_adjudication=CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION,
            intent_adjudication_digest=CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST,
        )
