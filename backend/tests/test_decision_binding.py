"""Tests for decision-binding canonical evidence helpers."""

from backend.app.core.decision_binding import (
    build_decision_binding,
    build_decision_binding_digest,
    canonical_decision_binding_json,
    decision_binding_from_mapping,
)
from backend.app.core.types import EndpointTrustLevel, RiskSource, RouteDecision


def test_decision_binding_canonical_json_is_stable() -> None:
    decision_binding = build_decision_binding(
        "share package",
        "qwen3.5:9b",
        "llm.generate",
        RouteDecision.REDACT_FORWARD,
        RiskSource.RULES_AND_ACTION_INTENT,
        EndpointTrustLevel.PUBLIC_CLOUD,
    )

    assert canonical_decision_binding_json(decision_binding) == (
        '{"model":"qwen3.5:9b","prompt_sha256":"3d24d16fd84b3532f9660bc949495c154947d90f08a1ae9cf7d10dae44d52c46",'
        '"risk_source":"rules+action_intent","route":"redact_forward","target":"llm.generate","trust_level":"public_cloud"}'
    )


def test_decision_binding_digest_changes_with_route() -> None:
    redact_forward = build_decision_binding(
        "share package",
        "qwen3.5:9b",
        "llm.generate",
        RouteDecision.REDACT_FORWARD,
        RiskSource.RULES_AND_ACTION_INTENT,
        EndpointTrustLevel.PUBLIC_CLOUD,
    )
    forward = build_decision_binding(
        "share package",
        "qwen3.5:9b",
        "llm.generate",
        RouteDecision.FORWARD,
        RiskSource.RULES_AND_ACTION_INTENT,
        EndpointTrustLevel.PUBLIC_CLOUD,
    )

    assert build_decision_binding_digest(redact_forward) != build_decision_binding_digest(forward)


def test_decision_binding_from_mapping_parses_enums() -> None:
    payload = {
        "prompt_sha256": "aa" * 32,
        "model": "qwen3.5:9b",
        "target": "llm.generate",
        "route": "redact_forward",
        "risk_source": "rules+secure_head+action_intent",
        "trust_level": "public_cloud",
    }

    decision_binding = decision_binding_from_mapping(payload)

    assert decision_binding.prompt_sha256 == "aa" * 32
    assert decision_binding.route == RouteDecision.REDACT_FORWARD
    assert decision_binding.risk_source == RiskSource.RULES_SECURE_HEAD_AND_ACTION_INTENT
    assert decision_binding.trust_level == EndpointTrustLevel.PUBLIC_CLOUD
