"""Pydantic request and response schemas for the API layer."""

from __future__ import annotations

from pydantic import BaseModel, Field, ValidationInfo, field_validator, model_validator

from backend.app.core.action_intent import (
    MAX_ACTION_SUMMARY_UTF8_BYTES,
    ActionIntent,
    EgressChannel,
    EgressIntent,
    IntentAdjudicationReason,
    IntentBinding,
    IntentConsistencyVerdict,
    IntentDataSensitivity,
    IntentSource,
)
from backend.app.core.execution_binding import ExecutionInputOrigin, ExecutionMode
from backend.app.core.input_limits import (
    MAX_ACTION_DATA_LABEL_COUNT,
    MAX_ACTION_DATA_LABEL_UTF8_BYTES,
    MAX_ACTION_SUBJECT_UTF8_BYTES,
    MAX_ACTION_TYPE_UTF8_BYTES,
    MAX_EGRESS_DESTINATION_UTF8_BYTES,
    MAX_EGRESS_PURPOSE_UTF8_BYTES,
    MAX_MODEL_UTF8_BYTES,
    validate_confirmation_target_budget,
)
from backend.app.core.types import (
    AttestationState,
    EndpointTrustLevel,
    OutputAction,
    RiskLevel,
    RiskSource,
    RouteDecision,
)


def _validate_action_summary_budget(value: str, *, field_name: str) -> str:
    if len(value.encode("utf-8")) > MAX_ACTION_SUMMARY_UTF8_BYTES:
        msg = f"{field_name} exceeds maximum length of {MAX_ACTION_SUMMARY_UTF8_BYTES} UTF-8 bytes"
        raise ValueError(msg)
    return value


def _validate_utf8_budget(value: str, *, field_name: str, max_bytes: int) -> str:
    if len(value.encode("utf-8")) > max_bytes:
        msg = f"{field_name} exceeds maximum length of {max_bytes} UTF-8 bytes"
        raise ValueError(msg)
    return value


def _validate_non_blank_text(value: str, *, field_name: str) -> str:
    if not value.strip():
        msg = f"{field_name} must not be blank"
        raise ValueError(msg)
    return value


class EgressIntentModel(BaseModel):
    channel: EgressChannel
    purpose: str = Field(min_length=1)
    destination: str | None = None

    @field_validator("purpose")
    @classmethod
    def validate_purpose_budget(cls, value: str) -> str:
        return _validate_utf8_budget(
            value,
            field_name="purpose",
            max_bytes=MAX_EGRESS_PURPOSE_UTF8_BYTES,
        )

    @field_validator("destination")
    @classmethod
    def validate_destination_budget(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_utf8_budget(
            value,
            field_name="destination",
            max_bytes=MAX_EGRESS_DESTINATION_UTF8_BYTES,
        )

    def to_core(self) -> EgressIntent:
        return EgressIntent(
            channel=self.channel,
            purpose=self.purpose,
            destination=self.destination,
        )


class ActionIntentModel(BaseModel):
    action_type: str = Field(min_length=1)
    subject: str = Field(min_length=1)
    data_labels: list[str] = Field(default_factory=list)
    egress: EgressIntentModel | None = None

    @field_validator("action_type", "subject")
    @classmethod
    def validate_non_blank_fields(cls, value: str, info: ValidationInfo) -> str:
        field_name = info.field_name or "value"
        value = _validate_non_blank_text(value, field_name=field_name)
        max_bytes = (
            MAX_ACTION_TYPE_UTF8_BYTES
            if field_name == "action_type"
            else MAX_ACTION_SUBJECT_UTF8_BYTES
        )
        return _validate_utf8_budget(value, field_name=field_name, max_bytes=max_bytes)

    @field_validator("data_labels")
    @classmethod
    def validate_data_labels_budget(cls, value: list[str]) -> list[str]:
        if len(value) > MAX_ACTION_DATA_LABEL_COUNT:
            msg = f"data_labels exceeds maximum count of {MAX_ACTION_DATA_LABEL_COUNT}"
            raise ValueError(msg)
        for label in value:
            _validate_utf8_budget(
                label,
                field_name="data_labels",
                max_bytes=MAX_ACTION_DATA_LABEL_UTF8_BYTES,
            )
        return value

    def to_core(self) -> ActionIntent:
        return ActionIntent(
            action_type=self.action_type,
            subject=self.subject,
            data_labels=tuple(self.data_labels),
            egress=self.egress.to_core() if self.egress is not None else None,
        )


class IntentBindingModel(BaseModel):
    source: IntentSource
    action_intent_summary: str = Field(min_length=1)
    action_intent_digest: str | None = None
    egress_intent_digest: str | None = None

    @field_validator("action_intent_summary")
    @classmethod
    def validate_action_intent_summary(cls, value: str) -> str:
        return _validate_action_summary_budget(value, field_name="action_intent_summary")

    @model_validator(mode="after")
    def validate_binding_contract(self) -> IntentBindingModel:
        if self.source == IntentSource.PROVIDED and self.action_intent_digest is None:
            msg = "action_intent_digest is required when source=provided"
            raise ValueError(msg)
        if self.source == IntentSource.LEGACY_PROMPT_ONLY and (
            self.action_intent_digest is not None or self.egress_intent_digest is not None
        ):
            msg = "legacy_prompt_only intent_binding must not include digests"
            raise ValueError(msg)
        if self.egress_intent_digest is not None and self.action_intent_digest is None:
            msg = "egress_intent_digest requires action_intent_digest"
            raise ValueError(msg)
        return self

    def to_core(self) -> IntentBinding:
        return IntentBinding(
            source=self.source,
            action_intent_summary=self.action_intent_summary,
            action_intent_digest=self.action_intent_digest,
            egress_intent_digest=self.egress_intent_digest,
        )


class ChatRequest(BaseModel):
    """Incoming chat request from the user."""

    prompt: str = Field(min_length=1)
    model: str | None = None
    action_intent: ActionIntentModel | None = None
    session_id: str | None = None
    capability: str | None = None
    confirmation_token: str | None = None

    @field_validator("model")
    @classmethod
    def validate_model_budget(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_utf8_budget(
            value,
            field_name="model",
            max_bytes=MAX_MODEL_UTF8_BYTES,
        )


class ProtectedComputeWitnessResponse(BaseModel):
    input_origin: ExecutionInputOrigin = ExecutionInputOrigin.NONE
    runtime_generation: int | None = None
    runtime_binding_hash: str | None = None
    encoder_measurement: str | None = None
    head_measurement: str | None = None
    encoder_load_epoch: int | None = None
    head_load_epoch: int | None = None
    buffer_epoch: int | None = None


class ExecutionBindingResponse(BaseModel):
    mode: ExecutionMode
    input_origin: ExecutionInputOrigin
    protected_components: list[str] = Field(default_factory=list)
    runtime_generation: int | None = None
    runtime_binding_hash: str | None = None
    encoder_measurement: str | None = None
    head_measurement: str | None = None
    encoder_load_epoch: int | None = None
    head_load_epoch: int | None = None
    buffer_epoch: int | None = None


class DecisionBindingResponse(BaseModel):
    prompt_sha256: str
    model: str
    target: str
    route: RouteDecision
    risk_source: RiskSource
    trust_level: EndpointTrustLevel


class IntentAdjudicationModel(BaseModel):
    action_type: str = Field(min_length=1)
    subject: str = Field(min_length=1)
    egress_channel: EgressChannel | None = None
    data_sensitivity: IntentDataSensitivity
    data_label_count: int = Field(ge=0)
    reason_codes: list[IntentAdjudicationReason] = Field(default_factory=list)
    consistency_verdict: IntentConsistencyVerdict
    intent_risk: RiskLevel


class ChatResponse(BaseModel):
    """Chat response returned to the user."""

    request_id: str
    path: RouteDecision
    input_risk: RiskLevel
    model: str
    response: str
    redaction_applied: bool = False
    redaction_count: int = 0
    redacted_types: list[str] = Field(default_factory=list)
    output_filtered: bool = False
    output_risk: RiskLevel = RiskLevel.NORMAL
    output_action: OutputAction = OutputAction.ALLOW
    confirmation_bound: bool = False
    confirmation_display_bound: bool = False
    attestation_state: AttestationState | None = None
    measurement: str | None = None
    evidence_type: str | None = None
    approval_generation: int | None = None
    runtime_binding_hash: str | None = None
    protected_compute_witness: ProtectedComputeWitnessResponse | None = None
    decision_binding: DecisionBindingResponse | None = None
    decision_binding_digest: str | None = None
    intent_binding: IntentBindingModel | None = None
    execution_binding: ExecutionBindingResponse | None = None
    execution_binding_digest: str | None = None
    intent_adjudication: IntentAdjudicationModel | None = None
    intent_adjudication_digest: str | None = None
    secure_inference_applied: bool = False
    secure_inference_label: RiskLevel | None = None
    secure_inference_score: float | None = None
    risk_source: RiskSource = RiskSource.RULES


class HealthResponse(BaseModel):
    """Health check response."""

    status: str = "ok"


class ValidationRuntimeStatusResponse(BaseModel):
    engine: str
    endpoint_trust_level: EndpointTrustLevel
    require_trusted_confirmation: bool
    enable_secure_inference_classifier: bool
    ta_require_attestation_verification: bool
    attestation_state: AttestationState
    secure_runtime_ready: bool
    storage_state: str | None = None
    canonical_validation_blockers: list[str] = Field(default_factory=list)
    canonical_validation_ready: bool


class SecureRuntimeStorageResponse(BaseModel):
    state: str | None = None
    reason: str | None = None
    persisted_generation: int | None = None
    witness_generation: int | None = None


class SecureRuntimeComponentResponse(BaseModel):
    measurement: str | None = None
    load_epoch: int | None = None
    state: str


class AttestedRuntimeSnapshotResponse(BaseModel):
    generation: int | None = None
    binding_hash: str | None = None
    storage_state: str | None = None
    storage_reason: str | None = None
    persisted_generation: int | None = None
    witness_generation: int | None = None


class SecureRuntimeResponse(BaseModel):
    ready: bool
    generation: int | None = None
    binding_hash: str | None = None
    feature_dim: int | None = None
    hidden_dim: int | None = None
    output_dim: int | None = None
    encoder_measurement: str | None = None
    head_measurement: str | None = None
    message: str | None = None
    storage: SecureRuntimeStorageResponse
    attested: AttestedRuntimeSnapshotResponse | None = None
    attested_consistent: bool | None = None
    attested_consistency_reason: str | None = None
    components: dict[str, SecureRuntimeComponentResponse]


class AttestationStatusResponse(BaseModel):
    engine: str
    attestation_state: AttestationState
    measurement: str | None = None
    evidence_type: str | None = None
    message: str | None = None
    secure_runtime: SecureRuntimeResponse


class MeasurementEventResponse(BaseModel):
    index: int
    event_type: int
    event_name: str
    digest: str
    label: str
    runtime_generation: int
    component_load_epoch: int | None = None
    buffer_epoch: int | None = None
    execution_input_origin: ExecutionInputOrigin = ExecutionInputOrigin.NONE


class MeasurementLogResponse(BaseModel):
    pcr: str
    events: list[MeasurementEventResponse]


class ComponentStatusEntryResponse(BaseModel):
    id: int
    name: str
    state: str
    measurement: str | None = None
    load_epoch: int


class ComponentStatusResponse(BaseModel):
    runtime_generation: int | None = None
    storage: SecureRuntimeStorageResponse
    components: list[ComponentStatusEntryResponse]


class ConfirmationChallengeRequest(BaseModel):
    """Request for a trusted confirmation challenge."""

    prompt: str = Field(min_length=1)
    model: str | None = None
    action_intent: ActionIntentModel | None = None
    target: str = "llm.generate"

    @field_validator("model")
    @classmethod
    def validate_model_budget(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_utf8_budget(
            value,
            field_name="model",
            max_bytes=MAX_MODEL_UTF8_BYTES,
        )

    @field_validator("target")
    @classmethod
    def validate_target_budget(cls, value: str) -> str:
        return validate_confirmation_target_budget(
            value,
            field_name="target",
        )


class ConfirmationChallengeResponse(BaseModel):
    """Secure World challenge metadata for a high-risk action."""

    required: bool
    available: bool
    reason: str | None = None
    input_risk: RiskLevel
    path: RouteDecision
    action_digest: str | None = None
    action_summary: str | None = None
    display_hash: str | None = None
    approval_generation: int | None = None
    runtime_binding_hash: str | None = None
    protected_compute_witness: ProtectedComputeWitnessResponse | None = None
    decision_binding: DecisionBindingResponse | None = None
    decision_binding_digest: str | None = None
    intent_binding: IntentBindingModel | None = None
    execution_binding: ExecutionBindingResponse | None = None
    execution_binding_digest: str | None = None
    intent_adjudication: IntentAdjudicationModel | None = None
    intent_adjudication_digest: str | None = None
    session_id: str | None = None
    capability: str | None = None
    target: str | None = None
    attestation_state: AttestationState = AttestationState.NOT_APPLICABLE
    measurement: str | None = None
    evidence_type: str | None = None


class ConfirmationApproveRequest(BaseModel):
    """Request to approve a Secure World action challenge."""

    session_id: str = Field(min_length=1)
    capability: str = Field(min_length=1)
    action_digest: str = Field(min_length=1)
    action_summary: str = Field(min_length=1)
    display_hash: str = Field(min_length=1)
    runtime_binding_hash: str = Field(min_length=1)
    approval_generation: int | None = None
    intent_binding: IntentBindingModel

    @field_validator("action_summary")
    @classmethod
    def validate_action_summary(cls, value: str) -> str:
        return _validate_action_summary_budget(value, field_name="action_summary")

    @model_validator(mode="after")
    def validate_intent_binding_summary(self) -> ConfirmationApproveRequest:
        if self.intent_binding.action_intent_summary != self.action_summary:
            msg = "intent_binding.action_intent_summary must match action_summary"
            raise ValueError(msg)
        return self


class ConfirmationApproveResponse(BaseModel):
    """Issued trusted confirmation token."""

    session_id: str
    action_digest: str
    display_hash: str
    confirmation_token: str
    attestation_state: AttestationState
    measurement: str | None = None
    approval_generation: int | None = None
    runtime_binding_hash: str
    protected_compute_witness: ProtectedComputeWitnessResponse | None = None
    decision_binding: DecisionBindingResponse | None = None
    decision_binding_digest: str | None = None
    intent_binding: IntentBindingModel | None = None
    execution_binding: ExecutionBindingResponse | None = None
    execution_binding_digest: str | None = None
