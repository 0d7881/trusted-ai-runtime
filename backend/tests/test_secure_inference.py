"""Tests for the secure inference vertical slice."""

import json
from dataclasses import replace

import pytest

from backend.app.core.action_intent import ActionIntent, EgressChannel, EgressIntent
from backend.app.core.config import Settings
from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    ExecutionMode,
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
    PolicyEngine,
    SecureInferenceDecision,
    SecureInferenceStatus,
)
from backend.app.policy.redactor import RedactionResult
from backend.app.policy.risk_encoder import load_risk_encoder
from backend.app.service.confirmation import SecureInferenceUnavailableError, evaluate_policy


def write_encoder(path: str) -> None:
    payload = {
        "feature_dim": 4,
        "max_tokens": 8,
        "vocab": {
            "salary": [0.8, 0.1, 0.0, 0.0],
            "salary__blog": [-0.5, 0.0, 0.0, 0.0],
            "salary__salary": [0.4, 0.0, 0.0, 0.0],
            "客": [0.7, 0.0, 0.0, 0.0],
            "户": [0.5, 0.0, 0.0, 0.0],
            "客__户": [0.3, 0.0, 0.0, 0.0],
            "blog": [-0.4, 0.0, 0.0, 0.0],
        },
        "unknown_embedding": [0.0, 0.0, 0.0, 0.0],
        "bias": [0.1, 0.0, 0.0, 0.0],
    }
    with open(path, "w", encoding="utf-8") as file:
        json.dump(payload, file, ensure_ascii=False)


class SecureFakeEngine(PolicyEngine):
    def __init__(
        self,
        *,
        rules_risk: RiskLevel,
        secure_decision: SecureInferenceDecision,
        status: SecureInferenceStatus,
        supports_secure_inference: bool = True,
        report: AttestationReport | None = None,
    ) -> None:
        self._rules_risk = rules_risk
        self._secure_decision = secure_decision
        self._status = status
        self._supports_secure_inference = supports_secure_inference
        self._report = report or AttestationReport(state=AttestationState.VERIFIED)
        self.prompt_execution_proof_requests: list[bool] = []
        self.prompt_prechecked_statuses: list[SecureInferenceStatus | None] = []

    def _decision_for_request(self, include_execution_proof: bool) -> SecureInferenceDecision:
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
                runtime_generation=self._secure_decision.generation or self._status.generation,
                runtime_binding_hash=(
                    self._status.execution_binding_hash or self._status.binding_hash
                ),
                encoder_measurement=(
                    self._secure_decision.encoder_measurement or self._status.encoder_measurement
                ),
                head_measurement=(
                    self._secure_decision.head_measurement
                    or self._status.head_measurement
                    or self._status.measurement
                ),
                encoder_load_epoch=self._status.encoder_load_epoch,
                head_load_epoch=self._status.head_load_epoch,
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

    def classify(self, text: str) -> ClassificationResult:
        return ClassificationResult(risk_level=self._rules_risk, reasons=[], matched_patterns=[])

    def redact(self, text: str) -> RedactionResult:
        return RedactionResult(redacted_text=text, redaction_count=0, redacted_types=[])

    def decide_route(
        self,
        risk_level: RiskLevel,
        trust_level: EndpointTrustLevel,
        *,
        force_redact: bool = False,
    ) -> RouteDecision:
        if risk_level == RiskLevel.BLOCKED:
            return RouteDecision.REJECT
        if risk_level == RiskLevel.NORMAL:
            return RouteDecision.FORWARD
        if trust_level == EndpointTrustLevel.PUBLIC_CLOUD or force_redact:
            return RouteDecision.REDACT_FORWARD
        return RouteDecision.FORWARD

    def get_attestation_report(self) -> AttestationReport:
        return self._report

    def supports_secure_inference(self) -> bool:
        return self._supports_secure_inference

    def get_secure_inference_status(self) -> SecureInferenceStatus:
        return self._status

    def infer_risk_from_features(
        self,
        features: tuple[float, ...],
        threshold: float,
        *,
        include_execution_proof: bool = False,
    ) -> SecureInferenceDecision:
        assert len(features) == 4
        assert threshold == 0.65
        return self._decision_for_request(include_execution_proof)

    def infer_risk_from_prompt(
        self,
        prompt: str,
        threshold: float,
        *,
        include_execution_proof: bool = False,
        prechecked_status: SecureInferenceStatus | None = None,
    ) -> SecureInferenceDecision:
        assert prompt
        assert threshold == 0.65
        self.prompt_prechecked_statuses.append(prechecked_status)
        self.prompt_execution_proof_requests.append(include_execution_proof)
        return self._decision_for_request(include_execution_proof)


class ConfirmationCapableSecureFakeEngine(SecureFakeEngine):
    def supports_trusted_confirmation(self) -> bool:
        return True


class PromptDriftConfirmationEngine(ConfirmationCapableSecureFakeEngine):
    def __init__(
        self,
        *,
        rules_risk: RiskLevel,
        secure_decision: SecureInferenceDecision,
        prompt_status: SecureInferenceStatus,
        refreshed_status: SecureInferenceStatus,
        prompt_report: AttestationReport,
        refreshed_report: AttestationReport,
        refreshed_prompt_status: SecureInferenceStatus | None = None,
        refresh_after_prompt_infer_calls: tuple[int, ...] = (1,),
    ) -> None:
        super().__init__(
            rules_risk=rules_risk,
            secure_decision=secure_decision,
            status=prompt_status,
            report=prompt_report,
        )
        self._prompt_status = prompt_status
        self._refreshed_status = refreshed_status
        self._refreshed_report = refreshed_report
        self._refreshed_prompt_status = refreshed_prompt_status or refreshed_status
        self._refresh_after_prompt_infer_calls = set(refresh_after_prompt_infer_calls)
        self._prompt_infer_call_count = 0
        self._refresh_after_infer = False

    def get_prompt_inference_status(
        self,
        *,
        use_cached_recoverable_blocker: bool = False,
    ) -> SecureInferenceStatus:
        del use_cached_recoverable_blocker
        if self._refresh_after_infer:
            return self._refreshed_prompt_status
        return self._prompt_status

    def get_secure_inference_status(self) -> SecureInferenceStatus:
        if self._refresh_after_infer:
            return self._refreshed_status
        return self._status

    def get_attestation_report(self) -> AttestationReport:
        if self._refresh_after_infer:
            return self._refreshed_report
        return self._report

    def infer_risk_from_prompt(
        self,
        prompt: str,
        threshold: float,
        *,
        include_execution_proof: bool = False,
        prechecked_status: SecureInferenceStatus | None = None,
    ) -> SecureInferenceDecision:
        self._prompt_infer_call_count += 1
        if self._prompt_infer_call_count in self._refresh_after_prompt_infer_calls:
            self._refresh_after_infer = True
        return super().infer_risk_from_prompt(
            prompt,
            threshold,
            include_execution_proof=include_execution_proof,
            prechecked_status=prechecked_status,
        )


def test_risk_encoder_runtime(tmp_path) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))

    encoder = load_risk_encoder(str(encoder_path))
    features = encoder.encode_prompt("salary blog salary")

    assert encoder.feature_dim == 4
    assert len(features) == 4
    assert features[0] > 0.1


def test_risk_encoder_uses_bigram_features(tmp_path) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))

    encoder = load_risk_encoder(str(encoder_path))
    strong = encoder.encode_prompt("salary salary")
    weak = encoder.encode_prompt("salary blog")

    assert strong[0] > weak[0]


def test_evaluate_policy_promotes_normal_to_sensitive(tmp_path) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
        require_trusted_confirmation=False,
    )
    engine = ConfirmationCapableSecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
        ),
        status=SecureInferenceStatus(
            ready=True,
            feature_dim=4,
            hidden_dim=3,
            output_dim=2,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
            binding_hash="de" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
        ),
    )

    evaluation = evaluate_policy("salary review", settings, engine)

    assert evaluation.risk_level == RiskLevel.SENSITIVE
    assert evaluation.route == RouteDecision.REDACT_FORWARD
    assert evaluation.secure_inference_applied is True
    assert evaluation.secure_inference_label == RiskLevel.SENSITIVE
    assert evaluation.risk_source == RiskSource.RULES_AND_SECURE_HEAD
    assert evaluation.secure_inference_encoder_measurement == "ab" * 32
    assert evaluation.secure_inference_head_measurement == "aa" * 32
    assert evaluation.secure_inference_generation == 2
    assert evaluation.approval_generation == 2
    assert evaluation.runtime_binding_hash == "de" * 32
    assert evaluation.execution_binding is not None
    assert evaluation.execution_binding.mode == ExecutionMode.PROMPT_INFERENCE
    assert evaluation.execution_binding.protected_components == (
        "risk_encoder",
        "risk_head",
    )
    assert evaluation.execution_binding.runtime_generation == 2
    assert evaluation.execution_binding.runtime_binding_hash == "de" * 32
    assert evaluation.protected_compute_witness is not None
    assert evaluation.protected_compute_witness.runtime_generation == 2
    assert evaluation.protected_compute_witness.runtime_binding_hash == "de" * 32
    assert evaluation.protected_compute_witness.encoder_measurement == "ab" * 32
    assert evaluation.protected_compute_witness.head_measurement == "aa" * 32
    assert evaluation.protected_compute_witness.encoder_load_epoch == 3
    assert evaluation.protected_compute_witness.head_load_epoch == 4
    assert (
        evaluation.protected_compute_witness.runtime_generation
        == evaluation.execution_binding.runtime_generation
    )
    assert engine.prompt_prechecked_statuses == [engine._status]
    assert engine.prompt_execution_proof_requests == [False]


def test_evaluate_policy_requests_execution_proof_for_public_confirmation_path(tmp_path) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
        require_trusted_confirmation=True,
    )
    engine = ConfirmationCapableSecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.NORMAL,
            sensitive_score=0.31,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
        ),
        status=SecureInferenceStatus(
            ready=True,
            feature_dim=4,
            hidden_dim=3,
            output_dim=2,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
            binding_hash="de" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
            storage_reason="none",
        ),
    )

    evaluation = evaluate_policy("salary review", settings, engine)

    assert evaluation.confirmation_required is True
    assert evaluation.execution_proof == "cc" * 32
    assert engine.prompt_execution_proof_requests == [True]


def test_evaluate_policy_reruns_prompt_inference_for_local_confirmation_proof(tmp_path) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.LOCAL,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
        require_trusted_confirmation=True,
    )
    engine = ConfirmationCapableSecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
        ),
        status=SecureInferenceStatus(
            ready=True,
            feature_dim=4,
            hidden_dim=3,
            output_dim=2,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
            binding_hash="de" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
            storage_reason="none",
        ),
    )

    evaluation = evaluate_policy("salary review", settings, engine)

    assert evaluation.confirmation_required is True
    assert evaluation.execution_proof == "cc" * 32
    assert engine.prompt_prechecked_statuses == [engine._status, engine._status]
    assert engine.prompt_execution_proof_requests == [False, True]


def test_evaluate_policy_fails_closed_on_inconsistent_confirmation_proof_replay(
    tmp_path,
) -> None:
    class MismatchReplayEngine(ConfirmationCapableSecureFakeEngine):
        def infer_risk_from_prompt(
            self,
            prompt: str,
            threshold: float,
            *,
            include_execution_proof: bool = False,
            prechecked_status: SecureInferenceStatus | None = None,
        ) -> SecureInferenceDecision:
            assert prompt
            assert threshold == 0.65
            self.prompt_prechecked_statuses.append(prechecked_status)
            self.prompt_execution_proof_requests.append(include_execution_proof)
            if not include_execution_proof:
                return self._decision_for_request(False)
            initial = self._decision_for_request(False)
            return replace(
                initial,
                generation=3,
                execution_binding_digest="aa" * 32,
                execution_input_hash="bb" * 32,
                execution_proof="cc" * 32,
            )

    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.LOCAL,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
        require_trusted_confirmation=True,
    )
    engine = MismatchReplayEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
        ),
        status=SecureInferenceStatus(
            ready=True,
            feature_dim=4,
            hidden_dim=3,
            output_dim=2,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
            binding_hash="de" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
            storage_reason="none",
        ),
    )

    with pytest.raises(
        SecureInferenceUnavailableError,
        match="proof replay returned inconsistent confirmation evidence",
    ):
        evaluate_policy("salary review", settings, engine)
    assert engine.prompt_execution_proof_requests == [False, True]


def test_evaluate_policy_refreshes_runtime_truth_after_confirmation_proof_replay(
    tmp_path,
) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.LOCAL,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
        require_trusted_confirmation=True,
    )
    prompt_status = SecureInferenceStatus(
        ready=True,
        feature_dim=4,
        hidden_dim=3,
        output_dim=2,
        measurement="aa" * 32,
        encoder_measurement="ab" * 32,
        head_measurement="aa" * 32,
        generation=2,
        binding_hash="de" * 32,
        execution_binding_hash="f1" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        storage_state="ready",
        storage_reason="none",
        attested=AttestedRuntimeSnapshot(
            generation=2,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
            persisted_generation=2,
            witness_generation=2,
        ),
        attested_consistent=True,
    )
    refreshed_status = SecureInferenceStatus(
        ready=True,
        feature_dim=4,
        hidden_dim=3,
        output_dim=2,
        measurement="bb" * 32,
        encoder_measurement="bc" * 32,
        head_measurement="bb" * 32,
        generation=6,
        binding_hash="ef" * 32,
        execution_binding_hash="f2" * 32,
        encoder_load_epoch=7,
        head_load_epoch=8,
        storage_state="ready",
        storage_reason="none",
        attested=AttestedRuntimeSnapshot(
            generation=6,
            binding_hash="ef" * 32,
            storage_state="ready",
            storage_reason="none",
            persisted_generation=6,
            witness_generation=6,
        ),
        attested_consistent=True,
    )
    authoritative_binding = ExecutionBinding(
        mode=ExecutionMode.PROMPT_INFERENCE,
        input_origin=ExecutionInputOrigin.PROMPT,
        runtime_generation=5,
        runtime_binding_hash="f1" * 32,
        encoder_measurement="c1" * 32,
        head_measurement="c2" * 32,
        encoder_load_epoch=8,
        head_load_epoch=9,
    )
    prompt_report = AttestationReport(
        state=AttestationState.VERIFIED,
        attested_runtime=prompt_status.attested,
    )
    refreshed_report = AttestationReport(
        state=AttestationState.VERIFIED,
        attested_runtime=refreshed_status.attested,
    )
    engine = PromptDriftConfirmationEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            execution_binding=authoritative_binding,
        ),
        prompt_status=prompt_status,
        refreshed_status=refreshed_status,
        prompt_report=prompt_report,
        refreshed_report=refreshed_report,
        refresh_after_prompt_infer_calls=(2,),
    )

    evaluation = evaluate_policy("salary review", settings, engine)

    assert evaluation.confirmation_required is True
    assert evaluation.execution_proof == "cc" * 32
    assert evaluation.approval_generation == 6
    assert evaluation.runtime_binding_hash == "ef" * 32
    assert evaluation.execution_binding == authoritative_binding
    assert evaluation.protected_compute_witness is not None
    assert evaluation.protected_compute_witness.runtime_binding_hash == "f1" * 32
    assert engine.prompt_prechecked_statuses == [prompt_status, prompt_status]
    assert engine.prompt_execution_proof_requests == [False, True]


def test_evaluate_policy_fails_closed_when_prompt_path_drifts_after_confirmation_replay(
    tmp_path,
) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.LOCAL,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
        require_trusted_confirmation=True,
    )
    prompt_status = SecureInferenceStatus(
        ready=True,
        feature_dim=4,
        hidden_dim=3,
        output_dim=2,
        measurement="aa" * 32,
        encoder_measurement="ab" * 32,
        head_measurement="aa" * 32,
        generation=2,
        binding_hash="de" * 32,
        execution_binding_hash="f1" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        storage_state="ready",
        storage_reason="none",
        attested=AttestedRuntimeSnapshot(
            generation=2,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
            persisted_generation=2,
            witness_generation=2,
        ),
        attested_consistent=True,
    )
    refreshed_status = SecureInferenceStatus(
        ready=True,
        feature_dim=4,
        hidden_dim=3,
        output_dim=2,
        measurement="bb" * 32,
        encoder_measurement="bc" * 32,
        head_measurement="bb" * 32,
        generation=6,
        binding_hash="ef" * 32,
        execution_binding_hash="f2" * 32,
        encoder_load_epoch=7,
        head_load_epoch=8,
        storage_state="ready",
        storage_reason="none",
        attested=AttestedRuntimeSnapshot(
            generation=6,
            binding_hash="ef" * 32,
            storage_state="ready",
            storage_reason="none",
            persisted_generation=6,
            witness_generation=6,
        ),
        attested_consistent=True,
    )
    refreshed_prompt_status = replace(
        refreshed_status,
        message="Protected secure inference pipeline is not ready (post-replay drift)",
        prompt_probe_blocker="Protected secure inference pipeline is not ready (post-replay drift)",
    )
    prompt_report = AttestationReport(
        state=AttestationState.VERIFIED,
        attested_runtime=prompt_status.attested,
    )
    refreshed_report = AttestationReport(
        state=AttestationState.VERIFIED,
        attested_runtime=refreshed_status.attested,
    )
    engine = PromptDriftConfirmationEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            execution_binding=ExecutionBinding(
                mode=ExecutionMode.PROMPT_INFERENCE,
                input_origin=ExecutionInputOrigin.PROMPT,
                runtime_generation=5,
                runtime_binding_hash="f1" * 32,
                encoder_measurement="c1" * 32,
                head_measurement="c2" * 32,
                encoder_load_epoch=8,
                head_load_epoch=9,
            ),
        ),
        prompt_status=prompt_status,
        refreshed_status=refreshed_status,
        prompt_report=prompt_report,
        refreshed_report=refreshed_report,
        refreshed_prompt_status=refreshed_prompt_status,
        refresh_after_prompt_infer_calls=(2,),
    )

    with pytest.raises(
        SecureInferenceUnavailableError,
        match="post-replay drift",
    ):
        evaluate_policy("salary review", settings, engine)
    assert engine.prompt_execution_proof_requests == [False, True]


def test_evaluate_policy_fails_closed_when_prompt_probe_is_blocked(tmp_path) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
    )
    engine = ConfirmationCapableSecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
        ),
        status=SecureInferenceStatus(
            ready=True,
            feature_dim=4,
            hidden_dim=3,
            output_dim=2,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
            binding_hash="de" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
            storage_reason="none",
            message="Protected secure inference pipeline is not ready (protocol probe timed out)",
            prompt_probe_blocker=(
                "Protected secure inference pipeline is not ready (protocol probe timed out)"
            ),
        ),
    )

    with pytest.raises(
        SecureInferenceUnavailableError,
        match="protocol probe timed out",
    ):
        evaluate_policy("salary review", settings, engine)
    assert engine.prompt_execution_proof_requests == []


def test_evaluate_policy_rejects_inconsistent_execution_binding_digest(tmp_path) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
    )
    engine = ConfirmationCapableSecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
            execution_binding_digest="00" * 32,
        ),
        status=SecureInferenceStatus(
            ready=True,
            feature_dim=4,
            hidden_dim=3,
            output_dim=2,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
            binding_hash="de" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
            storage_reason="none",
        ),
    )

    with pytest.raises(RuntimeError, match="inconsistent execution binding digest"):
        evaluate_policy("salary review", settings, engine)


def test_evaluate_policy_uses_authoritative_execution_binding_from_secure_decision(
    tmp_path,
) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
    )
    preflight_status = SecureInferenceStatus(
        ready=True,
        feature_dim=4,
        hidden_dim=3,
        output_dim=2,
        measurement="aa" * 32,
        encoder_measurement="ab" * 32,
        head_measurement="aa" * 32,
        generation=2,
        binding_hash="de" * 32,
        execution_binding_hash="ef" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        storage_state="ready",
        storage_reason="none",
    )
    authoritative_binding = ExecutionBinding(
        mode=ExecutionMode.PROMPT_INFERENCE,
        input_origin=ExecutionInputOrigin.PROMPT,
        runtime_generation=5,
        runtime_binding_hash="f1" * 32,
        encoder_measurement="c1" * 32,
        head_measurement="c2" * 32,
        encoder_load_epoch=8,
        head_load_epoch=9,
    )
    engine = ConfirmationCapableSecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            execution_binding=authoritative_binding,
        ),
        status=preflight_status,
    )

    evaluation = evaluate_policy("salary review", settings, engine)

    assert evaluation.execution_binding == authoritative_binding
    assert evaluation.execution_binding_digest == build_execution_binding_digest(
        authoritative_binding
    )
    assert evaluation.protected_compute_witness is not None
    assert evaluation.protected_compute_witness.runtime_generation == 5
    assert evaluation.protected_compute_witness.runtime_binding_hash == "f1" * 32
    assert evaluation.protected_compute_witness.encoder_load_epoch == 8
    assert evaluation.protected_compute_witness.head_load_epoch == 9
    assert evaluation.secure_inference_generation == 5
    assert evaluation.secure_inference_encoder_measurement == "c1" * 32
    assert evaluation.secure_inference_head_measurement == "c2" * 32
    assert evaluation.runtime_binding_hash == "de" * 32


def test_evaluate_policy_refreshes_runtime_gate_state_after_prompt_infer(tmp_path) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
    )
    prompt_status = SecureInferenceStatus(
        ready=True,
        feature_dim=4,
        hidden_dim=3,
        output_dim=2,
        measurement="aa" * 32,
        encoder_measurement="ab" * 32,
        head_measurement="aa" * 32,
        generation=2,
        binding_hash="de" * 32,
        execution_binding_hash="f1" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        storage_state="ready",
        storage_reason="none",
        attested=AttestedRuntimeSnapshot(
            generation=2,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
            persisted_generation=2,
            witness_generation=2,
        ),
        attested_consistent=True,
    )
    refreshed_status = SecureInferenceStatus(
        ready=True,
        feature_dim=4,
        hidden_dim=3,
        output_dim=2,
        measurement="bb" * 32,
        encoder_measurement="bc" * 32,
        head_measurement="bb" * 32,
        generation=6,
        binding_hash="ef" * 32,
        execution_binding_hash="f1" * 32,
        encoder_load_epoch=7,
        head_load_epoch=8,
        storage_state="ready",
        storage_reason="none",
        attested=AttestedRuntimeSnapshot(
            generation=6,
            binding_hash="ef" * 32,
            storage_state="ready",
            storage_reason="none",
            persisted_generation=6,
            witness_generation=6,
        ),
        attested_consistent=True,
    )
    authoritative_binding = ExecutionBinding(
        mode=ExecutionMode.PROMPT_INFERENCE,
        input_origin=ExecutionInputOrigin.PROMPT,
        runtime_generation=5,
        runtime_binding_hash="f1" * 32,
        encoder_measurement="c1" * 32,
        head_measurement="c2" * 32,
        encoder_load_epoch=8,
        head_load_epoch=9,
    )
    prompt_report = AttestationReport(
        state=AttestationState.VERIFIED,
        attested_runtime=prompt_status.attested,
    )
    refreshed_report = AttestationReport(
        state=AttestationState.VERIFIED,
        attested_runtime=refreshed_status.attested,
    )
    engine = PromptDriftConfirmationEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            execution_binding=authoritative_binding,
        ),
        prompt_status=prompt_status,
        refreshed_status=refreshed_status,
        prompt_report=prompt_report,
        refreshed_report=refreshed_report,
    )

    evaluation = evaluate_policy("salary review", settings, engine)

    assert evaluation.approval_generation == 6
    assert evaluation.runtime_binding_hash == "ef" * 32
    assert evaluation.execution_binding == authoritative_binding
    assert evaluation.protected_compute_witness is not None
    assert evaluation.protected_compute_witness.runtime_binding_hash == "f1" * 32
    assert evaluation.secure_inference_generation == 5


def test_evaluate_policy_fails_closed_when_runtime_drifts_after_prompt_precheck(
    tmp_path,
) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
    )
    prompt_status = SecureInferenceStatus(
        ready=True,
        feature_dim=4,
        hidden_dim=3,
        output_dim=2,
        measurement="aa" * 32,
        encoder_measurement="ab" * 32,
        head_measurement="aa" * 32,
        generation=2,
        binding_hash="de" * 32,
        execution_binding_hash="f1" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        storage_state="ready",
        storage_reason="none",
        attested=AttestedRuntimeSnapshot(
            generation=2,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
            persisted_generation=2,
            witness_generation=2,
        ),
        attested_consistent=True,
    )
    refreshed_status = SecureInferenceStatus(
        ready=True,
        feature_dim=4,
        hidden_dim=3,
        output_dim=2,
        measurement="bb" * 32,
        encoder_measurement="bc" * 32,
        head_measurement="bb" * 32,
        generation=6,
        binding_hash="ef" * 32,
        execution_binding_hash="f1" * 32,
        encoder_load_epoch=7,
        head_load_epoch=8,
        storage_state="ready",
        storage_reason="none",
        attested=AttestedRuntimeSnapshot(
            generation=2,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
            persisted_generation=2,
            witness_generation=2,
        ),
        attested_consistent=False,
        attested_consistency_reason=(
            "Attested runtime snapshot does not match live secure runtime status (binding_hash)"
        ),
    )
    prompt_report = AttestationReport(
        state=AttestationState.VERIFIED,
        attested_runtime=prompt_status.attested,
    )
    engine = PromptDriftConfirmationEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            execution_binding=ExecutionBinding(
                mode=ExecutionMode.PROMPT_INFERENCE,
                input_origin=ExecutionInputOrigin.PROMPT,
                runtime_generation=5,
                runtime_binding_hash="f1" * 32,
                encoder_measurement="c1" * 32,
                head_measurement="c2" * 32,
                encoder_load_epoch=8,
                head_load_epoch=9,
            ),
        ),
        prompt_status=prompt_status,
        refreshed_status=refreshed_status,
        prompt_report=prompt_report,
        refreshed_report=prompt_report,
    )

    with pytest.raises(
        SecureInferenceUnavailableError,
        match="Attested runtime snapshot does not match live secure runtime status",
    ):
        evaluate_policy("salary review", settings, engine)


def test_evaluate_policy_fails_closed_when_prompt_path_drifts_after_proof_carrying_infer(
    tmp_path,
) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        require_trusted_confirmation=True,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
    )
    prompt_status = SecureInferenceStatus(
        ready=True,
        feature_dim=4,
        hidden_dim=3,
        output_dim=2,
        measurement="aa" * 32,
        encoder_measurement="ab" * 32,
        head_measurement="aa" * 32,
        generation=2,
        binding_hash="de" * 32,
        execution_binding_hash="f1" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        storage_state="ready",
        storage_reason="none",
        attested=AttestedRuntimeSnapshot(
            generation=2,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
            persisted_generation=2,
            witness_generation=2,
        ),
        attested_consistent=True,
    )
    refreshed_status = SecureInferenceStatus(
        ready=True,
        feature_dim=4,
        hidden_dim=3,
        output_dim=2,
        measurement="bb" * 32,
        encoder_measurement="bc" * 32,
        head_measurement="bb" * 32,
        generation=6,
        binding_hash="ef" * 32,
        execution_binding_hash="f2" * 32,
        encoder_load_epoch=7,
        head_load_epoch=8,
        storage_state="ready",
        storage_reason="none",
        attested=AttestedRuntimeSnapshot(
            generation=6,
            binding_hash="ef" * 32,
            storage_state="ready",
            storage_reason="none",
            persisted_generation=6,
            witness_generation=6,
        ),
        attested_consistent=True,
    )
    refreshed_prompt_status = replace(
        refreshed_status,
        message="Protected secure inference pipeline is not ready (post-infer drift)",
        prompt_probe_blocker="Protected secure inference pipeline is not ready (post-infer drift)",
    )
    prompt_report = AttestationReport(
        state=AttestationState.VERIFIED,
        attested_runtime=prompt_status.attested,
    )
    refreshed_report = AttestationReport(
        state=AttestationState.VERIFIED,
        attested_runtime=refreshed_status.attested,
    )
    engine = PromptDriftConfirmationEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            execution_binding=ExecutionBinding(
                mode=ExecutionMode.PROMPT_INFERENCE,
                input_origin=ExecutionInputOrigin.PROMPT,
                runtime_generation=5,
                runtime_binding_hash="f1" * 32,
                encoder_measurement="c1" * 32,
                head_measurement="c2" * 32,
                encoder_load_epoch=8,
                head_load_epoch=9,
            ),
        ),
        prompt_status=prompt_status,
        refreshed_status=refreshed_status,
        prompt_report=prompt_report,
        refreshed_report=refreshed_report,
        refreshed_prompt_status=refreshed_prompt_status,
    )

    with pytest.raises(
        SecureInferenceUnavailableError,
        match="post-infer drift",
    ):
        evaluate_policy("salary review", settings, engine)
    assert engine.prompt_execution_proof_requests == [True]


def test_evaluate_policy_allows_non_confirmation_request_after_post_infer_storage_drift(
    tmp_path,
) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
        require_trusted_confirmation=False,
    )
    prompt_status = SecureInferenceStatus(
        ready=True,
        feature_dim=4,
        hidden_dim=3,
        output_dim=2,
        measurement="aa" * 32,
        encoder_measurement="ab" * 32,
        head_measurement="aa" * 32,
        generation=2,
        binding_hash="de" * 32,
        execution_binding_hash="f1" * 32,
        encoder_load_epoch=3,
        head_load_epoch=4,
        storage_state="ready",
        storage_reason="none",
        attested=AttestedRuntimeSnapshot(
            generation=2,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
            persisted_generation=2,
            witness_generation=2,
        ),
        attested_consistent=True,
    )
    refreshed_status = SecureInferenceStatus(
        ready=True,
        feature_dim=4,
        hidden_dim=3,
        output_dim=2,
        measurement="bb" * 32,
        encoder_measurement="bc" * 32,
        head_measurement="bb" * 32,
        generation=6,
        binding_hash=None,
        execution_binding_hash="f1" * 32,
        encoder_load_epoch=7,
        head_load_epoch=8,
        storage_state="sealed_missing",
        storage_reason="sealed_missing",
        attested=AttestedRuntimeSnapshot(
            generation=6,
            binding_hash=None,
            storage_state="sealed_missing",
            storage_reason="sealed_missing",
            persisted_generation=6,
            witness_generation=6,
        ),
        attested_consistent=True,
    )
    prompt_report = AttestationReport(
        state=AttestationState.VERIFIED,
        attested_runtime=prompt_status.attested,
    )
    refreshed_report = AttestationReport(
        state=AttestationState.VERIFIED,
        attested_runtime=refreshed_status.attested,
    )
    engine = PromptDriftConfirmationEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.NORMAL,
            sensitive_score=0.31,
            execution_binding=ExecutionBinding(
                mode=ExecutionMode.PROMPT_INFERENCE,
                input_origin=ExecutionInputOrigin.PROMPT,
                runtime_generation=5,
                runtime_binding_hash="f1" * 32,
                encoder_measurement="c1" * 32,
                head_measurement="c2" * 32,
                encoder_load_epoch=8,
                head_load_epoch=9,
            ),
        ),
        prompt_status=prompt_status,
        refreshed_status=refreshed_status,
        prompt_report=prompt_report,
        refreshed_report=refreshed_report,
    )

    evaluation = evaluate_policy("salary review", settings, engine)

    assert evaluation.confirmation_required is False
    assert evaluation.route == RouteDecision.FORWARD
    assert evaluation.approval_generation == 6
    assert evaluation.runtime_binding_hash is None
    assert evaluation.execution_proof is None
    assert engine.prompt_execution_proof_requests == [False]


def test_evaluate_policy_promotes_normal_to_sensitive_from_action_intent() -> None:
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        require_trusted_confirmation=True,
        enable_secure_inference_classifier=False,
    )
    engine = SecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.NORMAL,
            sensitive_score=0.21,
        ),
        status=SecureInferenceStatus(
            ready=True,
            generation=2,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
        ),
        supports_secure_inference=False,
        report=AttestationReport(state=AttestationState.VERIFIED),
    )
    action_intent = ActionIntent(
        action_type="prepare_external_approval_summary",
        subject="incident review share package",
        data_labels=("customer_impact",),
        egress=EgressIntent(
            channel=EgressChannel.PUBLIC_CLOUD_MODEL,
            purpose="draft customer-safe summary",
            destination="cloud_llm:qwen3.5:9b",
        ),
    )

    evaluation = evaluate_policy(
        "share package",
        settings,
        engine,
        action_intent=action_intent,
    )

    assert evaluation.risk_level == RiskLevel.SENSITIVE
    assert evaluation.risk_source == RiskSource.RULES_AND_ACTION_INTENT
    assert evaluation.confirmation_required is True
    assert evaluation.route == RouteDecision.REDACT_FORWARD
    assert evaluation.intent_adjudication is not None
    assert evaluation.intent_adjudication.egress_channel == EgressChannel.PUBLIC_CLOUD_MODEL
    assert evaluation.intent_adjudication.data_label_count == 1
    assert evaluation.intent_adjudication.data_sensitivity.value == "declared"
    assert [reason.value for reason in evaluation.intent_adjudication.reason_codes] == [
        "non_local_egress",
        "declared_data_labels",
    ]
    assert evaluation.intent_adjudication.intent_risk == RiskLevel.SENSITIVE
    assert evaluation.execution_binding is None


def test_evaluate_policy_ignores_whitespace_only_action_intent_labels() -> None:
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=False,
    )
    engine = SecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.NORMAL,
            sensitive_score=0.21,
        ),
        status=SecureInferenceStatus(
            ready=True,
            generation=2,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
        ),
        supports_secure_inference=False,
        report=AttestationReport(state=AttestationState.VERIFIED),
    )
    action_intent = ActionIntent(
        action_type="prepare_external_approval_summary",
        subject="incident review share package",
        data_labels=("   ",),
        egress=EgressIntent(
            channel=EgressChannel.PUBLIC_CLOUD_MODEL,
            purpose="draft customer-safe summary",
            destination="cloud_llm:qwen3.5:9b",
        ),
    )

    evaluation = evaluate_policy(
        "share package",
        settings,
        engine,
        action_intent=action_intent,
    )

    assert evaluation.risk_level == RiskLevel.NORMAL
    assert evaluation.route == RouteDecision.FORWARD
    assert evaluation.intent_adjudication is not None
    assert evaluation.intent_adjudication.data_label_count == 0
    assert evaluation.intent_adjudication.data_sensitivity.value == "none"
    assert [reason.value for reason in evaluation.intent_adjudication.reason_codes] == [
        "non_local_egress",
    ]
    assert evaluation.intent_adjudication.intent_risk == RiskLevel.NORMAL


def test_evaluate_policy_ignores_unicode_whitespace_only_action_intent_labels() -> None:
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=False,
    )
    engine = SecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.NORMAL,
            sensitive_score=0.21,
        ),
        status=SecureInferenceStatus(
            ready=True,
            generation=2,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
        ),
        supports_secure_inference=False,
        report=AttestationReport(state=AttestationState.VERIFIED),
    )
    action_intent = ActionIntent(
        action_type="sync_external_report",
        subject="team\u3000status\u001cpackage",
        data_labels=("\u3000", "\u001c", "\u00a0"),
        egress=EgressIntent(
            channel=EgressChannel.PUBLIC_CLOUD_MODEL,
            purpose="draft\u3000customer\u001csummary",
            destination="cloud_llm:qwen3.5:9b",
        ),
    )

    evaluation = evaluate_policy(
        "share package",
        settings,
        engine,
        action_intent=action_intent,
    )

    assert evaluation.risk_level == RiskLevel.NORMAL
    assert evaluation.route == RouteDecision.FORWARD
    assert evaluation.intent_adjudication is not None
    assert evaluation.intent_adjudication.subject == "team status package"
    assert evaluation.intent_adjudication.egress_channel == EgressChannel.PUBLIC_CLOUD_MODEL
    assert evaluation.intent_adjudication.data_label_count == 0
    assert evaluation.intent_adjudication.data_sensitivity.value == "none"
    assert [reason.value for reason in evaluation.intent_adjudication.reason_codes] == [
        "non_local_egress",
    ]
    assert evaluation.intent_adjudication.intent_risk == RiskLevel.NORMAL


def test_evaluate_policy_marks_external_recipient_as_sensitive_intent() -> None:
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=False,
    )
    engine = SecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.NORMAL,
            sensitive_score=0.12,
        ),
        status=SecureInferenceStatus(
            ready=True,
            generation=2,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
        ),
        supports_secure_inference=False,
        report=AttestationReport(state=AttestationState.VERIFIED),
    )
    action_intent = ActionIntent(
        action_type="notify_vendor",
        subject="incident contact package",
        data_labels=(),
        egress=EgressIntent(
            channel=EgressChannel.EXTERNAL_RECIPIENT,
            purpose="send approval package",
            destination="mailto:security@example.com",
        ),
    )

    evaluation = evaluate_policy(
        "share package",
        settings,
        engine,
        action_intent=action_intent,
    )

    assert evaluation.risk_level == RiskLevel.SENSITIVE
    assert evaluation.intent_adjudication is not None
    assert [reason.value for reason in evaluation.intent_adjudication.reason_codes] == [
        "non_local_egress",
        "external_recipient",
    ]
    assert evaluation.intent_adjudication.intent_risk == RiskLevel.SENSITIVE
    assert evaluation.risk_source == RiskSource.RULES_AND_ACTION_INTENT


def test_evaluate_policy_binds_decision_measurements_into_protected_compute_witness(
    tmp_path,
) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
        require_trusted_confirmation=True,
    )
    engine = SecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.97,
            measurement="77" * 32,
            encoder_measurement="55" * 32,
            head_measurement="66" * 32,
            generation=9,
            buffer_epoch=6,
        ),
        status=SecureInferenceStatus(
            ready=True,
            feature_dim=4,
            hidden_dim=3,
            output_dim=2,
            measurement="22" * 32,
            encoder_measurement="11" * 32,
            head_measurement="22" * 32,
            generation=4,
            binding_hash="de" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
        ),
    )

    evaluation = evaluate_policy("salary review", settings, engine)

    assert evaluation.risk_level == RiskLevel.SENSITIVE
    assert evaluation.secure_inference_applied is True
    assert evaluation.secure_inference_encoder_measurement == "55" * 32
    assert evaluation.secure_inference_head_measurement == "66" * 32
    assert evaluation.secure_inference_generation == 9
    assert evaluation.approval_generation == 4
    assert evaluation.execution_binding is not None
    assert evaluation.execution_binding.input_origin == ExecutionInputOrigin.SHARED_BUFFER
    assert evaluation.execution_binding.mode == ExecutionMode.SHARED_BUFFER_INFERENCE
    assert evaluation.execution_binding.protected_components == ("risk_head",)
    assert evaluation.execution_binding.runtime_generation == 9
    assert evaluation.execution_binding.buffer_epoch == 6
    assert evaluation.protected_compute_witness is not None
    assert evaluation.protected_compute_witness.input_origin == ExecutionInputOrigin.SHARED_BUFFER
    assert evaluation.protected_compute_witness.runtime_generation == 9
    assert evaluation.protected_compute_witness.runtime_binding_hash == "de" * 32
    assert evaluation.protected_compute_witness.encoder_measurement == "55" * 32
    assert evaluation.protected_compute_witness.head_measurement == "66" * 32
    assert evaluation.protected_compute_witness.encoder_load_epoch == 3
    assert evaluation.protected_compute_witness.head_load_epoch == 4
    assert evaluation.protected_compute_witness.buffer_epoch == 6


def test_evaluate_policy_maps_raw_vector_origin_to_dedicated_execution_mode(tmp_path) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
        require_trusted_confirmation=True,
    )
    engine = SecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.97,
            measurement="77" * 32,
            encoder_measurement="55" * 32,
            head_measurement="66" * 32,
            generation=9,
            execution_input_origin=ExecutionInputOrigin.RAW_VECTOR,
        ),
        status=SecureInferenceStatus(
            ready=True,
            feature_dim=4,
            hidden_dim=3,
            output_dim=2,
            measurement="22" * 32,
            encoder_measurement="11" * 32,
            head_measurement="22" * 32,
            generation=4,
            binding_hash="de" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
        ),
    )

    evaluation = evaluate_policy("salary review", settings, engine)

    assert evaluation.execution_binding is not None
    assert evaluation.execution_binding.input_origin == ExecutionInputOrigin.RAW_VECTOR
    assert evaluation.execution_binding.mode == ExecutionMode.RAW_VECTOR_INFERENCE
    assert evaluation.execution_binding.protected_components == ("risk_head",)
    assert evaluation.execution_binding.runtime_generation == 9
    assert evaluation.execution_binding.buffer_epoch is None
    assert evaluation.protected_compute_witness is not None
    assert evaluation.protected_compute_witness.input_origin == ExecutionInputOrigin.RAW_VECTOR
    assert evaluation.protected_compute_witness.buffer_epoch is None


def test_evaluate_policy_builds_approval_only_execution_binding_when_confirmation_capable() -> None:
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        require_trusted_confirmation=True,
        enable_secure_inference_classifier=False,
    )
    engine = ConfirmationCapableSecureFakeEngine(
        rules_risk=RiskLevel.SENSITIVE,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.NORMAL,
            sensitive_score=0.21,
        ),
        status=SecureInferenceStatus(
            ready=True,
            generation=5,
            binding_hash="ef" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            encoder_load_epoch=7,
            head_load_epoch=8,
            storage_state="ready",
            storage_reason="none",
        ),
        supports_secure_inference=False,
        report=AttestationReport(state=AttestationState.VERIFIED),
    )

    evaluation = evaluate_policy("share package", settings, engine)

    assert evaluation.execution_binding is not None
    assert evaluation.execution_binding.input_origin == ExecutionInputOrigin.NONE
    assert evaluation.execution_binding.mode == ExecutionMode.APPROVAL_ONLY
    assert evaluation.execution_binding.protected_components == ()
    assert evaluation.execution_binding.runtime_generation == 5
    assert evaluation.execution_binding.runtime_binding_hash == "ef" * 32
    assert evaluation.execution_binding.encoder_load_epoch == 7
    assert evaluation.execution_binding.head_load_epoch == 8
    assert evaluation.protected_compute_witness is not None
    assert evaluation.protected_compute_witness.input_origin == ExecutionInputOrigin.NONE
    assert evaluation.protected_compute_witness.runtime_generation == 5
    assert evaluation.protected_compute_witness.runtime_binding_hash == "ef" * 32


def test_evaluate_policy_never_downgrades_rules(tmp_path) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
    )
    engine = SecureFakeEngine(
        rules_risk=RiskLevel.SENSITIVE,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.NORMAL,
            sensitive_score=0.22,
            measurement="bb" * 32,
            encoder_measurement="bc" * 32,
            head_measurement="bb" * 32,
            generation=3,
        ),
        status=SecureInferenceStatus(
            ready=True,
            feature_dim=4,
            hidden_dim=3,
            output_dim=2,
            measurement="bb" * 32,
            encoder_measurement="bc" * 32,
            head_measurement="bb" * 32,
            generation=3,
            binding_hash="ef" * 32,
            encoder_load_epoch=5,
            head_load_epoch=6,
            storage_state="ready",
        ),
    )

    evaluation = evaluate_policy("my email is test@example.com", settings, engine)

    assert evaluation.risk_level == RiskLevel.SENSITIVE
    assert evaluation.risk_source == RiskSource.RULES


def test_evaluate_policy_fail_closed_when_secure_inference_unavailable(tmp_path) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
    )
    engine = SecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.9,
            measurement="cc" * 32,
            encoder_measurement="cd" * 32,
            head_measurement="cc" * 32,
        ),
        status=SecureInferenceStatus(ready=False, message="head missing"),
        supports_secure_inference=False,
    )

    with pytest.raises(SecureInferenceUnavailableError, match="head missing"):
        evaluate_policy("salary review", settings, engine)


def test_evaluate_policy_fails_closed_when_attested_runtime_snapshot_mismatches(tmp_path) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
    )
    engine = SecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
        ),
        status=SecureInferenceStatus(
            ready=True,
            feature_dim=4,
            hidden_dim=3,
            output_dim=2,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
            binding_hash="de" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
            storage_reason="none",
            attested=AttestedRuntimeSnapshot(
                generation=2,
                binding_hash="ef" * 32,
                storage_state="ready",
                storage_reason="none",
                persisted_generation=2,
                witness_generation=2,
            ),
            attested_consistent=False,
            attested_consistency_reason=(
                "Attested runtime snapshot does not match live secure runtime status (binding_hash)"
            ),
        ),
        report=AttestationReport(state=AttestationState.VERIFIED),
    )

    with pytest.raises(
        SecureInferenceUnavailableError,
        match="Attested runtime snapshot does not match live secure runtime status",
    ):
        evaluate_policy("salary review", settings, engine)


@pytest.mark.parametrize(
    ("report_state", "report_message"),
    [
        (AttestationState.MEASURED, "measurement available"),
        (AttestationState.FAILED, "TEE attestation signature verification failed"),
    ],
)
def test_evaluate_policy_allows_unverified_attestation_when_verification_disabled(
    tmp_path,
    report_state: AttestationState,
    report_message: str,
) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
        ta_require_attestation_verification=False,
    )
    engine = SecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
        ),
        status=SecureInferenceStatus(
            ready=True,
            feature_dim=4,
            hidden_dim=3,
            output_dim=2,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
            binding_hash="de" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
            storage_reason="none",
            attested=AttestedRuntimeSnapshot(
                generation=2,
                binding_hash="de" * 32,
                storage_state="ready",
                storage_reason="none",
                persisted_generation=2,
                witness_generation=2,
            ),
            attested_consistent=True,
        ),
        report=AttestationReport(
            state=report_state,
            message=report_message,
        ),
    )

    evaluation = evaluate_policy("salary review", settings, engine)

    assert evaluation.risk_level == RiskLevel.SENSITIVE
    assert evaluation.secure_inference_applied is True
    assert evaluation.runtime_binding_hash == "de" * 32
    assert evaluation.protected_compute_witness is not None
    assert evaluation.protected_compute_witness.runtime_generation == 2
    assert evaluation.protected_compute_witness.encoder_load_epoch == 3
    assert evaluation.protected_compute_witness.head_load_epoch == 4


def test_evaluate_policy_requires_verified_attestation_when_verification_enabled(
    tmp_path,
) -> None:
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
        ta_require_attestation_verification=True,
    )
    engine = SecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
        ),
        status=SecureInferenceStatus(
            ready=True,
            feature_dim=4,
            hidden_dim=3,
            output_dim=2,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=2,
            binding_hash="de" * 32,
            storage_state="ready",
            storage_reason="none",
            attested=AttestedRuntimeSnapshot(
                generation=2,
                binding_hash="de" * 32,
                storage_state="ready",
                storage_reason="none",
                persisted_generation=2,
                witness_generation=2,
            ),
            attested_consistent=True,
        ),
        report=AttestationReport(
            state=AttestationState.MEASURED,
            message="measurement available",
        ),
    )

    with pytest.raises(
        SecureInferenceUnavailableError,
        match="Trusted runtime attestation is not verified",
    ):
        evaluate_policy("salary review", settings, engine)


def test_shared_memory_register_infer_release(tmp_path) -> None:
    """Shared memory buffer-ref mode: register → infer → release."""
    encoder_path = tmp_path / "risk_encoder.json"
    write_encoder(str(encoder_path))
    settings = Settings(
        endpoint_trust_level=EndpointTrustLevel.PUBLIC_CLOUD,
        enable_secure_inference_classifier=True,
        secure_inference_encoder_path=str(encoder_path),
        secure_inference_threshold=0.65,
    )
    engine = SecureFakeEngine(
        rules_risk=RiskLevel.NORMAL,
        secure_decision=SecureInferenceDecision(
            risk_level=RiskLevel.SENSITIVE,
            sensitive_score=0.91,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=4,
            buffer_zeroized=True,
            buffer_epoch=9,
        ),
        status=SecureInferenceStatus(
            ready=True,
            feature_dim=4,
            hidden_dim=3,
            output_dim=2,
            measurement="aa" * 32,
            encoder_measurement="ab" * 32,
            head_measurement="aa" * 32,
            generation=4,
            binding_hash="de" * 32,
            encoder_load_epoch=3,
            head_load_epoch=4,
            storage_state="ready",
        ),
    )

    evaluation = evaluate_policy("salary review", settings, engine)

    assert evaluation.risk_level == RiskLevel.SENSITIVE
    assert evaluation.secure_inference_applied is True
    assert evaluation.protected_compute_witness is not None
    assert evaluation.protected_compute_witness.input_origin == ExecutionInputOrigin.SHARED_BUFFER
    assert evaluation.protected_compute_witness.buffer_epoch == 9


def test_secure_inference_decision_buffer_zeroized() -> None:
    """SecureInferenceDecision supports buffer_zeroized field."""
    decision = SecureInferenceDecision(
        risk_level=RiskLevel.SENSITIVE,
        sensitive_score=0.8,
        measurement="cc" * 32,
        encoder_measurement="cd" * 32,
        head_measurement="cc" * 32,
        buffer_zeroized=True,
    )
    assert decision.buffer_zeroized is True

    decision_default = SecureInferenceDecision(
        risk_level=RiskLevel.NORMAL,
        sensitive_score=0.2,
        measurement="dd" * 32,
        encoder_measurement="de" * 32,
        head_measurement="dd" * 32,
    )
    assert decision_default.buffer_zeroized is False


def test_secure_inference_decision_buffer_epoch() -> None:
    """SecureInferenceDecision supports buffer_epoch field."""
    decision = SecureInferenceDecision(
        risk_level=RiskLevel.SENSITIVE,
        sensitive_score=0.88,
        measurement="ee" * 32,
        encoder_measurement="ef" * 32,
        head_measurement="ee" * 32,
        buffer_zeroized=True,
        buffer_epoch=3,
    )
    assert decision.buffer_epoch == 3
    assert decision.execution_input_origin is None

    decision_no_epoch = SecureInferenceDecision(
        risk_level=RiskLevel.NORMAL,
        sensitive_score=0.1,
        measurement="ff" * 32,
        encoder_measurement="fe" * 32,
        head_measurement="ff" * 32,
    )
    assert decision_no_epoch.buffer_epoch is None
