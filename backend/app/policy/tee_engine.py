"""Secure World runtime client backed by the mock TA process."""

from __future__ import annotations

from contextlib import suppress
from typing import TYPE_CHECKING

from backend.app.core.types import AttestationState, EndpointTrustLevel, RiskLevel, RouteDecision
from backend.app.policy.engine import AttestationReport, PolicyEngine, SecureInferenceStatus
from backend.app.policy.tee_engine_confirmation import TEEEngineConfirmationMixin
from backend.app.policy.tee_engine_runtime import TEEEngineRuntimeMixin
from backend.app.policy.tee_runtime.policy_ops import classify, redact, sign_audit
from backend.app.policy.tee_runtime.transport import TASocketClient

if TYPE_CHECKING:
    from backend.app.core.config import Settings
    from backend.app.policy.classifier import ClassificationResult
    from backend.app.policy.redactor import RedactionResult


class TEEEngine(TEEEngineConfirmationMixin, TEEEngineRuntimeMixin, PolicyEngine):
    """Secure World runtime client for trusted confirmation and policy logic."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._client_factory = TASocketClient
        self._client: TASocketClient | None = None
        self._measurement: str | None = None
        self._attestation_report = AttestationReport(state=AttestationState.NOT_APPLICABLE)
        self._secure_inference_supported = False
        self._secure_inference_status = SecureInferenceStatus(ready=False)
        self._require_client()

    @property
    def measurement(self) -> str | None:
        return self._measurement

    def classify(self, text: str) -> ClassificationResult:
        return classify(self._require_client(), text)

    def redact(self, text: str) -> RedactionResult:
        return redact(self._require_client(), text)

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
        if trust_level == EndpointTrustLevel.PUBLIC_CLOUD:
            return RouteDecision.REDACT_FORWARD
        if trust_level == EndpointTrustLevel.PRIVATE_CLOUD and force_redact:
            return RouteDecision.REDACT_FORWARD
        return RouteDecision.FORWARD

    def sign_audit(self, jsonl_line: str) -> str | None:
        return sign_audit(self._require_client(), jsonl_line)

    def close(self) -> None:
        if self._client is None:
            return
        self._client.close()
        self._client = None

    def __del__(self) -> None:
        with suppress(OSError):
            self.close()
