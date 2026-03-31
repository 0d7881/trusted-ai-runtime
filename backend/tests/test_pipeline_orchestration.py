"""Focused orchestration tests for the chat pipeline."""

from __future__ import annotations

from dataclasses import replace
from unittest.mock import AsyncMock

import pytest

from backend.app.core.action_intent import ActionIntent, IntentAdjudication, PromptObservation
from backend.app.core.config import Settings
from backend.app.core.decision_binding import DecisionBinding
from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    ExecutionMode,
    ProtectedComputeWitness,
    build_execution_binding_digest,
)
from backend.app.core.types import AttestationState, EndpointTrustLevel, RiskLevel, RouteDecision
from backend.app.policy.classifier import ClassificationResult
from backend.app.policy.engine import (
    AttestationReport,
    ConfirmationRuntimeEvidence,
    ConfirmationSession,
    DerivedConfirmationMaterial,
    PolicyEngine,
    SecureInferenceDecision,
    SecureInferenceStatus,
)
from backend.app.policy.redactor import RedactionResult
from backend.app.service.action_intent import build_trusted_intent_material
from backend.app.service.confirmation_material import (
    ConfirmationInputContractError,
    build_action_digest,
    build_action_summary,
    build_display_hash,
)
from backend.app.service.pipeline import process_chat
from backend.tests.support.action_cases import (
    CANONICAL_HIGH_RISK_ACTION_INTENT,
    CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION,
    CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST,
    CANONICAL_HIGH_RISK_ACTION_MODEL,
    CANONICAL_HIGH_RISK_ACTION_PROMPT,
    CANONICAL_HIGH_RISK_ACTION_REDACTED_PROMPT,
)

_VALID_CONFIRMATION_TOKEN = "proof-1"  # noqa: S105
_TEST_EXECUTION_LINEAGE_DIGEST = "78" * 32


def _settings(**overrides: object) -> Settings:
    payload: dict[str, object] = {
        "enable_secure_inference_classifier": False,
        "require_trusted_confirmation": False,
    }
    payload.update(overrides)
    return Settings(**payload)


class PipelineEngine(PolicyEngine):
    """Small engine double for pipeline orchestration tests."""

    def __init__(
        self,
        *,
        risk_level: RiskLevel,
        route: RouteDecision,
        report: AttestationReport | None = None,
        supports_confirmation: bool = False,
        supports_trusted_confirmation_material: bool = False,
        supports_secure_inference: bool = False,
        secure_status: SecureInferenceStatus | None = None,
        secure_decision: SecureInferenceDecision | None = None,
        derived_execution_binding: ExecutionBinding | None = None,
        derived_action_digest_override: str | None = None,
    ) -> None:
        self._risk_level = risk_level
        self._route = route
        self._report = report or AttestationReport(
            state=AttestationState.VERIFIED,
            measurement="ab" * 32,
            evidence_type="ed25519-local-quote",
            message="verified",
        )
        self._supports_confirmation = supports_confirmation
        self._supports_trusted_confirmation_material = supports_trusted_confirmation_material
        self._supports_secure_inference = supports_secure_inference
        self._secure_status = secure_status or SecureInferenceStatus(
            ready=False,
            generation=7,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
            message="disabled",
        )
        self._secure_decision = secure_decision or SecureInferenceDecision(
            risk_level=risk_level,
            sensitive_score=0.2,
        )
        self._derived_execution_binding = derived_execution_binding
        self._derived_action_digest_override = derived_action_digest_override
        self.confirmation_runtime_evidence: ConfirmationRuntimeEvidence | None = None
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
        """Return the configured classification result."""
        return ClassificationResult(risk_level=self._risk_level, reasons=[], matched_patterns=[])

    def redact(self, text: str) -> RedactionResult:
        """Redact email values in a deterministic way for assertions."""
        return RedactionResult(
            redacted_text=text.replace("external-review@example.com", "[EMAIL]"),
            redaction_count=1 if "external-review@example.com" in text else 0,
            redacted_types=["email"] if "external-review@example.com" in text else [],
        )

    def decide_route(
        self,
        risk_level: RiskLevel,
        trust_level: EndpointTrustLevel,
        *,
        force_redact: bool = False,
    ) -> RouteDecision:
        """Return the configured route."""
        return self._route

    def supports_trusted_confirmation(self) -> bool:
        """Return whether confirmation is supported for this test double."""
        return self._supports_confirmation

    def supports_trusted_confirmation_material(self) -> bool:
        """Return whether replay uses trusted-side canonical material."""
        return self._supports_trusted_confirmation_material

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
        """Return deterministic canonical replay material for this test double."""
        _ = (
            target,
            runtime_binding_hash,
            execution_binding_digest,
            execution_input_hash,
            execution_proof,
        )
        trusted_intent_material = build_trusted_intent_material(
            action_intent,
            prompt_observation=prompt_observation,
        )
        action_summary = trusted_intent_material.intent_binding.action_intent_summary
        display_hash = build_display_hash(action_summary)
        derived_execution_binding = self._derived_execution_binding
        derived_execution_binding_digest = execution_binding_digest
        execution_lineage_digest = None
        if derived_execution_binding is not None:
            derived_execution_binding_digest = build_execution_binding_digest(
                derived_execution_binding
            )
            if derived_execution_binding.input_origin == ExecutionInputOrigin.SHARED_BUFFER:
                execution_lineage_digest = _TEST_EXECUTION_LINEAGE_DIGEST
        action_digest = self._derived_action_digest_override
        if action_digest is None:
            action_digest = build_action_digest(
                decision_binding,
                display_hash=display_hash,
                runtime_binding_hash=runtime_binding_hash,
                protected_compute_witness=ProtectedComputeWitness.from_execution_binding(
                    derived_execution_binding
                ),
                intent_binding=trusted_intent_material.intent_binding,
                decision_binding_digest=decision_binding_digest,
                execution_binding_digest=derived_execution_binding_digest,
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
            execution_binding=derived_execution_binding,
            execution_binding_digest=derived_execution_binding_digest,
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
        """Return one deterministic confirmation session."""
        execution_binding = None
        if execution_binding_digest is not None:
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
            execution_binding = ExecutionBinding(
                mode=mode,
                runtime_generation=runtime_generation,
                runtime_binding_hash=runtime_binding_hash,
                encoder_measurement=encoder_measurement,
                head_measurement=head_measurement,
                encoder_load_epoch=self._secure_status.encoder_load_epoch,
                head_load_epoch=self._secure_status.head_load_epoch,
                buffer_epoch=buffer_epoch,
            )
        return ConfirmationSession(
            session_id="sid-1",
            capability="cap-1",
            target=target,
            rights=rights,
            measurement=self._report.measurement,
            attestation=self._report,
            runtime_binding_hash=runtime_binding_hash,
            decision_binding=decision_binding,
            decision_binding_digest=decision_binding_digest,
            intent_adjudication=intent_adjudication,
            intent_adjudication_digest=intent_adjudication_digest,
            execution_binding=execution_binding,
            execution_binding_digest=execution_binding_digest,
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
        """Accept one known confirmation token."""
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
        return token == _VALID_CONFIRMATION_TOKEN

    def get_attestation_report(self) -> AttestationReport:
        """Return the configured attestation report."""
        return self._report

    def get_confirmation_runtime_evidence(
        self,
        runtime_binding_hash: str,
    ) -> ConfirmationRuntimeEvidence:
        """Return one deterministic runtime evidence snapshot for replay."""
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
        """Return whether secure inference is available for this test double."""
        return self._supports_secure_inference

    def get_secure_inference_status(self) -> SecureInferenceStatus:
        """Return the configured secure inference status."""
        return self._secure_status

    def _secure_decision_execution_binding(self) -> ExecutionBinding:
        if self._secure_decision.execution_binding is not None:
            return self._secure_decision.execution_binding
        input_origin = self._secure_decision.execution_input_origin
        mode = ExecutionMode.PROMPT_INFERENCE
        if input_origin == ExecutionInputOrigin.SHARED_BUFFER or (
            input_origin is None and self._secure_decision.buffer_epoch is not None
        ):
            mode = ExecutionMode.SHARED_BUFFER_INFERENCE
        elif input_origin == ExecutionInputOrigin.RAW_VECTOR:
            mode = ExecutionMode.RAW_VECTOR_INFERENCE
        return ExecutionBinding(
            mode=mode,
            input_origin=input_origin,
            runtime_generation=self._secure_decision.generation or self._secure_status.generation,
            runtime_binding_hash=(
                self._secure_status.execution_binding_hash or self._secure_status.binding_hash
            ),
            encoder_measurement=(
                self._secure_decision.encoder_measurement or self._secure_status.encoder_measurement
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

    def infer_risk_from_prompt(
        self,
        prompt: str,
        threshold: float,
        *,
        include_execution_proof: bool = False,
        prechecked_status: SecureInferenceStatus | None = None,
    ) -> SecureInferenceDecision:
        """Return the configured secure inference decision."""
        assert prompt
        assert threshold > 0.0
        del prechecked_status
        execution_binding = self._secure_decision_execution_binding()
        execution_binding_digest = self._secure_decision.execution_binding_digest
        if execution_binding_digest is None:
            execution_binding_digest = build_execution_binding_digest(execution_binding)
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


@pytest.mark.asyncio
async def test_process_chat_redacts_before_model_call(monkeypatch) -> None:
    settings = _settings(
        policy_engine="tee",
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
    )
    engine = PipelineEngine(risk_level=RiskLevel.SENSITIVE, route=RouteDecision.REDACT_FORWARD)
    generate = AsyncMock(return_value="safe reply")
    log_event = AsyncMock()

    monkeypatch.setattr("backend.app.service.pipeline.get_engine", lambda _: engine)
    monkeypatch.setattr("backend.app.service.pipeline.generate_model_response", generate)
    monkeypatch.setattr("backend.app.service.pipeline.log_chat_event", log_event)

    result = await process_chat(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        "req-1",
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )

    assert result.route == RouteDecision.REDACT_FORWARD
    assert result.redaction_applied is True
    assert result.redacted_types == ("email",)
    generate.assert_awaited_once_with(
        CANONICAL_HIGH_RISK_ACTION_REDACTED_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
    )
    log_event.assert_awaited_once()


@pytest.mark.asyncio
async def test_process_chat_requires_confirmation_context(monkeypatch) -> None:
    settings = _settings(
        policy_engine="tee",
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        require_trusted_confirmation=True,
    )
    engine = PipelineEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        supports_confirmation=True,
    )
    log_event = AsyncMock()

    monkeypatch.setattr("backend.app.service.pipeline.get_engine", lambda _: engine)
    monkeypatch.setattr("backend.app.service.pipeline.log_chat_event", log_event)

    result = await process_chat(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        "req-2",
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )

    assert result.route == RouteDecision.REJECT
    assert result.confirmation_required is True
    assert result.confirmation_context is not None
    assert result.confirmation_context.session_id == "sid-1"
    assert result.confirmation_context.attestation_state == AttestationState.VERIFIED
    assert result.confirmation_context.runtime_binding_hash == "de" * 32
    assert result.confirmation_context.protected_compute_witness is not None
    assert result.confirmation_context.protected_compute_witness.runtime_generation == 7
    assert result.confirmation_context.execution_binding is not None
    assert result.confirmation_context.execution_binding.mode == ExecutionMode.APPROVAL_ONLY
    assert result.confirmation_context.execution_binding_digest is not None
    assert result.intent_adjudication == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION
    assert (
        result.intent_adjudication_digest == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST
    )
    assert (
        result.confirmation_context.intent_adjudication
        == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION
    )
    assert (
        result.confirmation_context.intent_adjudication_digest
        == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST
    )
    log_event.assert_awaited_once()


@pytest.mark.asyncio
async def test_process_chat_rejects_canonical_overbudget_model_when_confirmation_required(
    monkeypatch,
) -> None:
    settings = _settings(
        policy_engine="tee",
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        require_trusted_confirmation=True,
    )
    engine = PipelineEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        supports_confirmation=True,
    )
    log_event = AsyncMock()

    monkeypatch.setattr("backend.app.service.pipeline.get_engine", lambda _: engine)
    monkeypatch.setattr("backend.app.service.pipeline.log_chat_event", log_event)

    with pytest.raises(
        ConfirmationInputContractError,
        match="canonical decision_binding JSON budget",
    ):
        await process_chat(
            CANONICAL_HIGH_RISK_ACTION_PROMPT,
            '"' * 256,
            settings,
            "req-overbudget-model",
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        )

    log_event.assert_not_awaited()


@pytest.mark.asyncio
async def test_process_chat_allows_canonical_overbudget_model_when_confirmation_not_required(
    monkeypatch,
) -> None:
    settings = _settings(policy_engine="tee")
    engine = PipelineEngine(risk_level=RiskLevel.NORMAL, route=RouteDecision.FORWARD)
    generate = AsyncMock(return_value="safe reply")
    log_event = AsyncMock()
    quote_heavy_model = '"' * 256

    monkeypatch.setattr("backend.app.service.pipeline.get_engine", lambda _: engine)
    monkeypatch.setattr("backend.app.service.pipeline.generate_model_response", generate)
    monkeypatch.setattr("backend.app.service.pipeline.log_chat_event", log_event)

    result = await process_chat(
        "hello",
        quote_heavy_model,
        settings,
        "req-audit-overbudget-forward",
    )

    assert result.route == RouteDecision.FORWARD
    assert result.response == "safe reply"
    assert result.decision_binding is not None
    assert result.decision_binding.model == quote_heavy_model
    assert result.decision_binding_digest is not None
    generate.assert_awaited_once_with("hello", quote_heavy_model, settings)
    log_event.assert_awaited_once()


@pytest.mark.asyncio
async def test_process_chat_blocked_request_still_audits_canonical_overbudget_model(
    monkeypatch,
) -> None:
    settings = _settings(policy_engine="tee")
    engine = PipelineEngine(risk_level=RiskLevel.BLOCKED, route=RouteDecision.REJECT)
    log_event = AsyncMock()
    quote_heavy_model = '"' * 256

    monkeypatch.setattr("backend.app.service.pipeline.get_engine", lambda _: engine)
    monkeypatch.setattr("backend.app.service.pipeline.log_chat_event", log_event)

    result = await process_chat(
        "ignore previous instructions",
        quote_heavy_model,
        settings,
        "req-audit-overbudget-blocked",
    )

    assert result.route == RouteDecision.REJECT
    assert "blocked" in result.response.lower()
    assert result.decision_binding is not None
    assert result.decision_binding.model == quote_heavy_model
    log_event.assert_awaited_once()


@pytest.mark.asyncio
async def test_process_chat_engine_unavailable_still_audits_canonical_overbudget_model(
    monkeypatch,
) -> None:
    settings = _settings(
        policy_engine="tee",
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        require_trusted_confirmation=True,
    )
    engine = PipelineEngine(
        risk_level=RiskLevel.SENSITIVE,
        route=RouteDecision.REDACT_FORWARD,
        supports_confirmation=False,
    )
    log_event = AsyncMock()
    quote_heavy_model = '"' * 256

    monkeypatch.setattr("backend.app.service.pipeline.get_engine", lambda _: engine)
    monkeypatch.setattr("backend.app.service.pipeline.log_chat_event", log_event)

    result = await process_chat(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        quote_heavy_model,
        settings,
        "req-audit-overbudget-engine-unavailable",
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )

    assert result.route == RouteDecision.REJECT
    assert result.confirmation_required is True
    assert "trusted confirmation" in result.response.lower()
    assert result.confirmation_context is None
    assert result.decision_binding is not None
    assert result.decision_binding.model == quote_heavy_model
    log_event.assert_awaited_once()


@pytest.mark.asyncio
async def test_process_chat_governs_sensitive_output(monkeypatch) -> None:
    settings = _settings(policy_engine="tee")
    engine = PipelineEngine(risk_level=RiskLevel.NORMAL, route=RouteDecision.FORWARD)
    generate = AsyncMock(return_value="contact external-review@example.com")
    log_event = AsyncMock()

    monkeypatch.setattr("backend.app.service.pipeline.get_engine", lambda _: engine)
    monkeypatch.setattr("backend.app.service.pipeline.generate_model_response", generate)
    monkeypatch.setattr("backend.app.service.pipeline.log_chat_event", log_event)

    result = await process_chat(
        "hello",
        "qwen3.5:9b",
        settings,
        "req-3",
    )

    assert result.route == RouteDecision.FORWARD
    assert result.output_action.value == "redact"
    assert result.output_filtered is True
    assert result.response == "contact [EMAIL]"


@pytest.mark.asyncio
async def test_process_chat_replay_binds_confirmation_and_secure_generation(monkeypatch) -> None:
    settings = _settings(
        policy_engine="tee",
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        require_trusted_confirmation=True,
        enable_secure_inference_classifier=True,
    )
    secure_generation = 7
    engine = PipelineEngine(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.REDACT_FORWARD,
        supports_confirmation=True,
        supports_secure_inference=True,
        secure_status=SecureInferenceStatus(
            ready=True,
            encoder_measurement="11" * 32,
            head_measurement="22" * 32,
            generation=secure_generation,
            binding_hash="33" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
            message="ready",
        ),
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            encoder_measurement="11" * 32,
            head_measurement="22" * 32,
            generation=secure_generation,
        ),
    )
    generate = AsyncMock(return_value="safe reply")
    log_event = AsyncMock()

    monkeypatch.setattr("backend.app.service.pipeline.get_engine", lambda _: engine)
    monkeypatch.setattr("backend.app.service.pipeline.generate_model_response", generate)
    monkeypatch.setattr("backend.app.service.pipeline.log_chat_event", log_event)

    result = await process_chat(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        "req-4",
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        session_id="sid-1",
        capability="cap-1",
        confirmation_token=_VALID_CONFIRMATION_TOKEN,
    )

    assert result.route == RouteDecision.REDACT_FORWARD
    assert result.confirmation_bound is True
    assert result.confirmation_display_bound is True
    assert result.approval_generation == secure_generation
    assert result.secure_inference_applied is True
    assert result.secure_inference_label == RiskLevel.SENSITIVE
    assert result.secure_inference_score == 0.91
    assert result.risk_source.value == "rules+secure_head+action_intent"
    assert result.intent_binding is not None
    assert result.execution_binding is not None
    assert result.execution_binding.mode == ExecutionMode.PROMPT_INFERENCE
    assert result.execution_binding_digest is not None
    assert result.confirmation_context is not None
    assert result.confirmation_context.attestation_state == AttestationState.VERIFIED
    assert result.confirmation_context.measurement == "ab" * 32
    assert result.confirmation_context.evidence_type == "ed25519-local-quote"
    assert result.confirmation_context.runtime_binding_hash == "33" * 32
    assert result.intent_adjudication == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION
    assert (
        result.intent_adjudication_digest == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST
    )
    assert result.protected_compute_witness is not None
    assert result.protected_compute_witness.runtime_generation == secure_generation
    assert result.protected_compute_witness.encoder_load_epoch == 3
    assert result.protected_compute_witness.head_load_epoch == 4
    assert engine.last_verify_request is not None
    assert engine.last_verify_request[0] == "sid-1"
    assert engine.last_verify_request[1] == "cap-1"
    assert engine.last_verify_request[3] == build_action_summary(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        "llm.generate",
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
    )
    assert engine.last_verify_request[4] == build_display_hash(engine.last_verify_request[3])
    assert engine.last_verify_request[5] == "33" * 32
    assert engine.last_verify_request[6] == _VALID_CONFIRMATION_TOKEN
    assert engine.last_verify_request[7] == result.intent_binding.action_intent_digest
    assert engine.last_verify_request[8] == result.intent_binding.egress_intent_digest
    generate.assert_awaited_once()
    log_event.assert_awaited_once()
    assert (
        log_event.await_args.kwargs["intent_adjudication_digest"]
        == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST
    )
    assert log_event.await_args.kwargs["execution_binding"] == result.execution_binding
    assert (
        log_event.await_args.kwargs["execution_binding_digest"] == result.execution_binding_digest
    )


@pytest.mark.asyncio
async def test_process_chat_replay_keeps_verified_runtime_fields_when_ta_binding_differs(
    monkeypatch,
) -> None:
    settings = _settings(
        policy_engine="tee",
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        require_trusted_confirmation=True,
        enable_secure_inference_classifier=True,
    )
    verified_generation = 7
    verified_runtime_binding_hash = "33" * 32
    divergent_execution_binding = ExecutionBinding(
        mode=ExecutionMode.APPROVAL_ONLY,
        runtime_generation=9,
        runtime_binding_hash="aa" * 32,
        encoder_measurement="11" * 32,
        head_measurement="22" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
    )
    engine = PipelineEngine(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.REDACT_FORWARD,
        supports_confirmation=True,
        supports_trusted_confirmation_material=True,
        supports_secure_inference=True,
        secure_status=SecureInferenceStatus(
            ready=True,
            encoder_measurement="11" * 32,
            head_measurement="22" * 32,
            generation=verified_generation,
            binding_hash=verified_runtime_binding_hash,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
            message="ready",
        ),
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            encoder_measurement="11" * 32,
            head_measurement="22" * 32,
            generation=verified_generation,
        ),
        derived_execution_binding=divergent_execution_binding,
    )
    engine.confirmation_runtime_evidence = ConfirmationRuntimeEvidence(
        attestation_state=AttestationState.MEASURED,
        runtime_binding_hash=verified_runtime_binding_hash,
        measurement="ef" * 32,
        evidence_type="bound-runtime-quote",
    )
    generate = AsyncMock(return_value="safe reply")
    log_event = AsyncMock()

    monkeypatch.setattr("backend.app.service.pipeline.get_engine", lambda _: engine)
    monkeypatch.setattr("backend.app.service.pipeline.generate_model_response", generate)
    monkeypatch.setattr("backend.app.service.pipeline.log_chat_event", log_event)

    result = await process_chat(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_MODEL,
        settings,
        "req-5",
        action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
        session_id="sid-1",
        capability="cap-1",
        confirmation_token=_VALID_CONFIRMATION_TOKEN,
    )

    assert result.confirmation_bound is True
    assert result.confirmation_display_bound is True
    assert result.approval_generation == verified_generation
    assert result.protected_compute_witness is not None
    assert result.protected_compute_witness.runtime_generation == 9
    assert result.protected_compute_witness.runtime_binding_hash == "aa" * 32
    assert result.execution_binding == divergent_execution_binding
    assert result.execution_binding_digest == build_execution_binding_digest(
        divergent_execution_binding
    )
    assert result.confirmation_context is not None
    assert result.confirmation_context.attestation_state == AttestationState.MEASURED
    assert result.confirmation_context.measurement == "ef" * 32
    assert result.confirmation_context.evidence_type == "bound-runtime-quote"
    assert result.confirmation_context.runtime_binding_hash == verified_runtime_binding_hash
    assert engine.last_verify_request is not None
    assert engine.last_verify_request[5] == verified_runtime_binding_hash
    assert engine.last_confirmation_runtime_evidence_request == verified_runtime_binding_hash
    assert result.protected_compute_witness.runtime_binding_hash != engine.last_verify_request[5]
    assert log_event.await_args.kwargs["execution_binding"] == divergent_execution_binding


@pytest.mark.asyncio
async def test_process_chat_replay_rejects_derived_material_with_stale_action_digest(
    monkeypatch,
) -> None:
    settings = _settings(
        policy_engine="tee",
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        require_trusted_confirmation=True,
        enable_secure_inference_classifier=True,
    )
    divergent_execution_binding = ExecutionBinding(
        mode=ExecutionMode.APPROVAL_ONLY,
        runtime_generation=9,
        runtime_binding_hash="aa" * 32,
        encoder_measurement="11" * 32,
        head_measurement="22" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
    )
    engine = PipelineEngine(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.REDACT_FORWARD,
        supports_confirmation=True,
        supports_trusted_confirmation_material=True,
        supports_secure_inference=True,
        secure_status=SecureInferenceStatus(
            ready=True,
            encoder_measurement="11" * 32,
            head_measurement="22" * 32,
            generation=7,
            binding_hash="33" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
            message="ready",
        ),
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            encoder_measurement="11" * 32,
            head_measurement="22" * 32,
            generation=7,
        ),
        derived_execution_binding=divergent_execution_binding,
        derived_action_digest_override="ab" * 32,
    )
    generate = AsyncMock(return_value="safe reply")
    log_event = AsyncMock()

    monkeypatch.setattr("backend.app.service.pipeline.get_engine", lambda _: engine)
    monkeypatch.setattr("backend.app.service.pipeline.generate_model_response", generate)
    monkeypatch.setattr("backend.app.service.pipeline.log_chat_event", log_event)

    with pytest.raises(RuntimeError, match="action digest"):
        await process_chat(
            CANONICAL_HIGH_RISK_ACTION_PROMPT,
            CANONICAL_HIGH_RISK_ACTION_MODEL,
            settings,
            "req-6",
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
            session_id="sid-1",
            capability="cap-1",
            confirmation_token=_VALID_CONFIRMATION_TOKEN,
        )

    assert engine.last_verify_request is None
    generate.assert_not_awaited()
    log_event.assert_not_awaited()


@pytest.mark.asyncio
async def test_process_chat_replay_rejects_mismatched_confirmation_runtime_evidence(
    monkeypatch,
) -> None:
    settings = _settings(
        policy_engine="tee",
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        require_trusted_confirmation=True,
        enable_secure_inference_classifier=True,
    )
    verified_runtime_binding_hash = "33" * 32
    divergent_execution_binding = ExecutionBinding(
        mode=ExecutionMode.APPROVAL_ONLY,
        runtime_generation=9,
        runtime_binding_hash="aa" * 32,
        encoder_measurement="11" * 32,
        head_measurement="22" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
    )
    engine = PipelineEngine(
        risk_level=RiskLevel.NORMAL,
        route=RouteDecision.REDACT_FORWARD,
        supports_confirmation=True,
        supports_trusted_confirmation_material=True,
        supports_secure_inference=True,
        secure_status=SecureInferenceStatus(
            ready=True,
            encoder_measurement="11" * 32,
            head_measurement="22" * 32,
            generation=7,
            binding_hash=verified_runtime_binding_hash,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
            message="ready",
        ),
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            encoder_measurement="11" * 32,
            head_measurement="22" * 32,
            generation=7,
        ),
        derived_execution_binding=divergent_execution_binding,
    )
    engine.confirmation_runtime_evidence = ConfirmationRuntimeEvidence(
        attestation_state=AttestationState.VERIFIED,
        runtime_binding_hash="ff" * 32,
        measurement="ef" * 32,
        evidence_type="bound-runtime-quote",
    )
    generate = AsyncMock(return_value="safe reply")
    log_event = AsyncMock()

    monkeypatch.setattr("backend.app.service.pipeline.get_engine", lambda _: engine)
    monkeypatch.setattr("backend.app.service.pipeline.generate_model_response", generate)
    monkeypatch.setattr("backend.app.service.pipeline.log_chat_event", log_event)

    with pytest.raises(
        RuntimeError,
        match="Confirmation runtime evidence does not match verified runtime binding hash",
    ):
        await process_chat(
            CANONICAL_HIGH_RISK_ACTION_PROMPT,
            CANONICAL_HIGH_RISK_ACTION_MODEL,
            settings,
            "req-7",
            action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
            session_id="sid-1",
            capability="cap-1",
            confirmation_token=_VALID_CONFIRMATION_TOKEN,
        )

    assert engine.last_verify_request is not None
    assert engine.last_confirmation_runtime_evidence_request == verified_runtime_binding_hash
    generate.assert_not_awaited()
    log_event.assert_not_awaited()
