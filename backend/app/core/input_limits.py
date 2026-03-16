"""Shared UTF-8 request size limits for public API inputs."""

from __future__ import annotations

from backend.app.core.decision_binding import DecisionBinding, canonical_decision_binding_json
from backend.app.core.types import EndpointTrustLevel, RiskSource, RouteDecision

MAX_MODEL_UTF8_BYTES = 256
MAX_ACTION_TYPE_UTF8_BYTES = 128
MAX_ACTION_SUBJECT_UTF8_BYTES = 1024
MAX_ACTION_DATA_LABEL_COUNT = 64
MAX_ACTION_DATA_LABEL_UTF8_BYTES = 128
MAX_EGRESS_PURPOSE_UTF8_BYTES = 1024
MAX_EGRESS_DESTINATION_UTF8_BYTES = 512
MAX_CONFIRMATION_TARGET_UTF8_BYTES = 63
MAX_DECISION_BINDING_JSON_UTF8_BYTES = 511
_BUDGET_PROMPT_SHA256 = "0" * 64


def validate_confirmation_target_budget(
    target: str,
    *,
    field_name: str = "target",
) -> str:
    if len(target.encode("utf-8")) > MAX_CONFIRMATION_TARGET_UTF8_BYTES:
        msg = (
            f"{field_name} exceeds maximum length of "
            f"{MAX_CONFIRMATION_TARGET_UTF8_BYTES} UTF-8 bytes"
        )
        raise ValueError(msg)
    return target


def validate_decision_binding_storage_budget(
    model: str,
    *,
    target: str,
    route: RouteDecision,
    risk_source: RiskSource,
    trust_level: EndpointTrustLevel,
) -> str:
    if len(model.encode("utf-8")) > MAX_MODEL_UTF8_BYTES:
        msg = f"model exceeds maximum length of {MAX_MODEL_UTF8_BYTES} UTF-8 bytes"
        raise ValueError(msg)
    validate_confirmation_target_budget(target)
    decision_binding = DecisionBinding(
        prompt_sha256=_BUDGET_PROMPT_SHA256,
        model=model,
        target=target,
        route=route,
        risk_source=risk_source,
        trust_level=trust_level,
    )
    if (
        len(canonical_decision_binding_json(decision_binding).encode("utf-8"))
        > MAX_DECISION_BINDING_JSON_UTF8_BYTES
    ):
        msg = (
            "model exceeds canonical decision_binding JSON budget of "
            f"{MAX_DECISION_BINDING_JSON_UTF8_BYTES} UTF-8 bytes"
        )
        raise ValueError(msg)
    return model
