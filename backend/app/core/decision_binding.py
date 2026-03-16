"""Shared decision-binding evidence models."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass

from backend.app.core.types import EndpointTrustLevel, RiskSource, RouteDecision


@dataclass(frozen=True, slots=True)
class DecisionBinding:
    """Normal World decision facts bound into confirmation evidence."""

    prompt_sha256: str
    model: str
    target: str
    route: RouteDecision
    risk_source: RiskSource
    trust_level: EndpointTrustLevel


def build_decision_binding(
    prompt: str,
    model: str,
    target: str,
    route: RouteDecision,
    risk_source: RiskSource,
    trust_level: EndpointTrustLevel,
) -> DecisionBinding:
    return DecisionBinding(
        prompt_sha256=hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
        model=model,
        target=target,
        route=route,
        risk_source=risk_source,
        trust_level=trust_level,
    )


def decision_binding_payload(decision_binding: DecisionBinding) -> dict[str, object]:
    return {
        "prompt_sha256": decision_binding.prompt_sha256,
        "model": decision_binding.model,
        "target": decision_binding.target,
        "route": decision_binding.route.value,
        "risk_source": decision_binding.risk_source.value,
        "trust_level": decision_binding.trust_level.value,
    }


def canonical_decision_binding_json(decision_binding: DecisionBinding) -> str:
    return json.dumps(
        decision_binding_payload(decision_binding),
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )


def build_decision_binding_digest(decision_binding: DecisionBinding) -> str:
    payload = canonical_decision_binding_json(decision_binding).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def decision_binding_from_mapping(payload: Mapping[str, object]) -> DecisionBinding:
    prompt_sha256 = _required_str(payload.get("prompt_sha256"), field_name="prompt_sha256")
    model = _required_str(payload.get("model"), field_name="model")
    target = _required_str(payload.get("target"), field_name="target")
    route_raw = _required_str(payload.get("route"), field_name="route")
    risk_source_raw = _required_str(payload.get("risk_source"), field_name="risk_source")
    trust_level_raw = _required_str(payload.get("trust_level"), field_name="trust_level")
    return DecisionBinding(
        prompt_sha256=prompt_sha256,
        model=model,
        target=target,
        route=RouteDecision(route_raw),
        risk_source=RiskSource(risk_source_raw),
        trust_level=EndpointTrustLevel(trust_level_raw),
    )


def _required_str(value: object, *, field_name: str) -> str:
    if isinstance(value, str):
        return value
    msg = f"decision_binding.{field_name} must be a string"
    raise RuntimeError(msg)
