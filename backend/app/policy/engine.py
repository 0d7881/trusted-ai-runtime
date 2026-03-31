"""Policy engine abstraction layer.

Provides a unified interface for risk classification, redaction, and
route decision across three implementation tiers:
  - PythonEngine: pure Python policy modules
  - NativeEngine: C shared library via ctypes
  - TEEEngine: Secure World runtime simulator via IPC

The engine factory ``get_engine()`` selects the implementation based on
``settings.policy_engine``.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

from backend.app.core.action_intent import (
    ActionIntent,
    IntentAdjudication,
    PromptObservation,
    TrustedIntentMaterial,
)
from backend.app.core.decision_binding import DecisionBinding
from backend.app.core.types import AttestationState, EndpointTrustLevel, RiskLevel, RouteDecision
from backend.app.policy.classifier import ClassificationResult, classify_input
from backend.app.policy.contracts import (
    AttestationReport,
    AttestedRuntimeSnapshot,
    ComponentStatus,
    ConfirmationBinding,
    ConfirmationRuntimeEvidence,
    ConfirmationSession,
    DerivedConfirmationMaterial,
    IssuedConfirmation,
    MeasurementChain,
    MeasurementEvent,
    SecureInferenceDecision,
    SecureInferenceStatus,
    attested_runtime_consistency_reason,
    merge_attested_runtime_snapshot,
)
from backend.app.policy.redactor import RedactionResult, redact_text

if TYPE_CHECKING:
    from backend.app.core.config import Settings


class PolicyEngine(ABC):
    """Abstract base for all policy engine implementations."""

    @abstractmethod
    def classify(self, text: str) -> ClassificationResult:
        """Classify input text risk level.

        Args:
            text: The user prompt to classify.

        Returns:
            Classification result with risk level and matched patterns.
        """

    @abstractmethod
    def redact(self, text: str) -> RedactionResult:
        """Redact sensitive data from text.

        Args:
            text: The input text to redact.

        Returns:
            Redaction result with sanitized text and metadata.
        """

    @abstractmethod
    def decide_route(
        self,
        risk_level: RiskLevel,
        trust_level: EndpointTrustLevel,
        *,
        force_redact: bool = False,
    ) -> RouteDecision:
        """Determine routing decision based on risk and trust levels.

        Implements the trust-level matrix:
            BLOCKED  → always REJECT
            NORMAL   → always FORWARD
            SENSITIVE + LOCAL         → FORWARD (data stays on device)
            SENSITIVE + PRIVATE_CLOUD → FORWARD (or REDACT if force_redact)
            SENSITIVE + PUBLIC_CLOUD  → REDACT_FORWARD

        Args:
            risk_level: Input risk classification result.
            trust_level: Trust level of the LLM endpoint.
            force_redact: Force redaction for PRIVATE_CLOUD endpoints.

        Returns:
            Routing decision (FORWARD / REDACT_FORWARD / REJECT).
        """

    def sign_audit(self, jsonl_line: str) -> str | None:
        """Sign an audit log line with HMAC (TEE engine only).

        Default implementation returns None (no signing).

        Args:
            jsonl_line: The serialized JSONL audit line.

        Returns:
            HMAC hex string, or None if signing is not available.
        """
        return None

    def supports_trusted_confirmation(self) -> bool:
        """Return whether the engine can issue trusted confirmation tokens."""
        return False

    def supports_trusted_intent_evaluation(self) -> bool:
        """Return whether structured intent is canonically evaluated in the trusted side."""
        return False

    def evaluate_action_intent(
        self,
        action_intent: ActionIntent,
        *,
        prompt_observation: PromptObservation | None = None,
    ) -> TrustedIntentMaterial:
        """Return canonical trusted-side material for one structured action intent."""
        msg = "Trusted-side intent evaluation is not supported by this engine"
        raise RuntimeError(msg)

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
        """Open a trusted confirmation session.

        Args:
            request_id: Caller request identifier.
            target: Protected target action.
            rights: Rights requested for the session.

        Returns:
            Session metadata returned by the Secure World runtime.

        Raises:
            RuntimeError: If the engine does not support trusted confirmation.
        """
        msg = "Trusted confirmation is not supported by this engine"
        raise RuntimeError(msg)

    def supports_trusted_confirmation_material(self) -> bool:
        """Return whether approval material can be canonically derived in the trusted side."""
        return False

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
        """Return canonical approval material derived in the trusted side."""
        msg = "Trusted confirmation material derivation is not supported by this engine"
        raise RuntimeError(msg)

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
        """Issue a trusted confirmation token for the bound action."""
        msg = "Trusted confirmation is not supported by this engine"
        raise RuntimeError(msg)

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
        """Verify a trusted confirmation token."""
        return False

    def get_attestation_report(self) -> AttestationReport:
        """Return the current engine attestation report."""
        return AttestationReport(
            state=AttestationState.NOT_APPLICABLE,
            message="Attestation only available with tee engine",
        )

    def get_confirmation_runtime_evidence(
        self,
        runtime_binding_hash: str,
    ) -> ConfirmationRuntimeEvidence:
        """Return attestation evidence bound to one verified confirmation runtime."""
        report = self.get_attestation_report()
        return ConfirmationRuntimeEvidence(
            attestation_state=report.state,
            runtime_binding_hash=runtime_binding_hash,
            measurement=report.measurement,
            evidence_type=report.evidence_type,
        )

    def supports_secure_inference(self) -> bool:
        """Return whether the engine exposes a protected risk head."""
        return False

    def get_secure_inference_status(self) -> SecureInferenceStatus:
        """Return the current secure inference status."""
        return SecureInferenceStatus(
            ready=False,
            message="Secure inference only available with tee engine",
        )

    def get_prompt_inference_status(
        self,
        *,
        use_cached_recoverable_blocker: bool = False,
    ) -> SecureInferenceStatus:
        """Return the prompt-path secure inference status."""
        del use_cached_recoverable_blocker
        return self.get_secure_inference_status()

    def infer_risk_from_features(
        self,
        features: tuple[float, ...],
        threshold: float,
        *,
        include_execution_proof: bool = False,
    ) -> SecureInferenceDecision:
        """Infer risk from Normal World features inside the trusted side."""
        msg = "Secure inference is not supported by this engine"
        raise RuntimeError(msg)

    def infer_risk_from_prompt(
        self,
        prompt: str,
        threshold: float,
        *,
        include_execution_proof: bool = False,
        prechecked_status: SecureInferenceStatus | None = None,
    ) -> SecureInferenceDecision:
        """Infer risk from the raw prompt inside the trusted side."""
        del prechecked_status
        msg = "Prompt-bound secure inference is not supported by this engine"
        raise RuntimeError(msg)

    def get_measurement_log(self) -> MeasurementChain:
        """Return the current PCR-extend measurement chain."""
        msg = "Measurement log only available with tee engine"
        raise RuntimeError(msg)

    def get_component_status(self) -> tuple[ComponentStatus, ...]:
        """Return lifecycle status of all protected compute components."""
        return ()

    def seal(self, data: bytes) -> bytes:
        """Seal data bound to the current runtime measurement state.

        Raises:
            RuntimeError: If the engine does not support sealed storage.
        """
        msg = "Sealed storage is not supported by this engine"
        raise RuntimeError(msg)

    def unseal(self, blob: bytes) -> bytes:
        """Unseal a measurement-bound blob.

        Raises:
            RuntimeError: If the engine does not support sealed storage.
        """
        msg = "Sealed storage is not supported by this engine"
        raise RuntimeError(msg)

    def provision_artifact(self, name: str, data: bytes) -> ComponentStatus:
        """Provision a protected artifact with measurement binding.

        Raises:
            RuntimeError: If the engine does not support artifact provisioning.
        """
        msg = "Artifact provisioning is not supported by this engine"
        raise RuntimeError(msg)

    def revoke_artifact(self, component_id: int) -> None:
        """Revoke a protected artifact and invalidate sessions.

        Raises:
            RuntimeError: If the engine does not support artifact revocation.
        """
        msg = "Artifact revocation is not supported by this engine"
        raise RuntimeError(msg)


class PythonEngine(PolicyEngine):
    """Pure Python policy engine.

    Wraps existing ``classify_input()`` and ``redact_text()`` functions
    with the unified engine interface, adding trust-level-aware routing.
    """

    def classify(self, text: str) -> ClassificationResult:
        """Classify input using Python regex rules.

        Args:
            text: The user prompt to classify.

        Returns:
            Classification result with risk level and matched patterns.
        """
        return classify_input(text)

    def redact(self, text: str) -> RedactionResult:
        """Redact sensitive data using Python regex rules.

        Args:
            text: The input text to redact.

        Returns:
            Redaction result with sanitized text and metadata.
        """
        return redact_text(text)

    def decide_route(
        self,
        risk_level: RiskLevel,
        trust_level: EndpointTrustLevel,
        *,
        force_redact: bool = False,
    ) -> RouteDecision:
        """Apply the trust-level routing matrix.

        Args:
            risk_level: Input risk classification result.
            trust_level: Trust level of the LLM endpoint.
            force_redact: Force redaction for PRIVATE_CLOUD endpoints.

        Returns:
            Routing decision based on the trust matrix.
        """
        if risk_level == RiskLevel.BLOCKED:
            return RouteDecision.REJECT

        if risk_level == RiskLevel.NORMAL:
            return RouteDecision.FORWARD

        # SENSITIVE path — depends on trust level
        if trust_level == EndpointTrustLevel.PUBLIC_CLOUD:
            return RouteDecision.REDACT_FORWARD

        if trust_level == EndpointTrustLevel.PRIVATE_CLOUD and force_redact:
            return RouteDecision.REDACT_FORWARD

        # LOCAL or PRIVATE_CLOUD (without force) — data stays in trusted zone
        return RouteDecision.FORWARD


def get_engine(settings: Settings) -> PolicyEngine:
    """Create a policy engine instance based on configuration.

    Args:
        settings: Application settings with ``policy_engine`` field.

    Returns:
        A concrete PolicyEngine implementation.

    Raises:
        ValueError: If the configured engine type is unknown.
    """
    engine_type = settings.policy_engine

    if engine_type == "python":
        return PythonEngine()

    if engine_type == "native":
        from backend.app.policy.native_engine import NativeEngine

        engine: PolicyEngine = NativeEngine(settings.native_lib_path, settings.rules_config_path)
        return engine

    if engine_type == "tee":
        from backend.app.policy.tee_engine import TEEEngine

        tee_engine: PolicyEngine = TEEEngine(settings)
        return tee_engine

    msg = f"Unknown policy engine: {engine_type!r}. Use 'python', 'native', or 'tee'."
    raise ValueError(msg)


__all__ = [
    "AttestationReport",
    "AttestedRuntimeSnapshot",
    "ComponentStatus",
    "ConfirmationBinding",
    "ConfirmationRuntimeEvidence",
    "ConfirmationSession",
    "DerivedConfirmationMaterial",
    "IssuedConfirmation",
    "MeasurementChain",
    "MeasurementEvent",
    "PolicyEngine",
    "PythonEngine",
    "SecureInferenceDecision",
    "SecureInferenceStatus",
    "attested_runtime_consistency_reason",
    "get_engine",
    "merge_attested_runtime_snapshot",
]
