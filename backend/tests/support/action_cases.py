import json
from pathlib import Path

from backend.app.core.action_intent import ActionIntent, EgressChannel, EgressIntent
from backend.app.core.decision_binding import DecisionBinding
from backend.app.core.types import EndpointTrustLevel, RiskSource, RouteDecision
from backend.app.service.action_intent import (
    build_trusted_intent_material,
    observe_prompt_for_action,
)
from backend.app.service.confirmation_material import build_action_summary, build_display_hash

_CASE_PATH = (
    Path(__file__).resolve().parents[3]
    / "sample_data"
    / "action_cases"
    / "canonical_high_risk_action_approval.json"
)
_CASE = json.loads(_CASE_PATH.read_text(encoding="utf-8"))

CANONICAL_HIGH_RISK_ACTION_PROMPT = _CASE["prompt"]
CANONICAL_HIGH_RISK_ACTION_MODEL = _CASE["model"]
_CANONICAL_ACTION_INTENT = _CASE["action_intent"]
CANONICAL_HIGH_RISK_ACTION_INTENT = ActionIntent(
    action_type=_CANONICAL_ACTION_INTENT["action_type"],
    subject=_CANONICAL_ACTION_INTENT["subject"],
    data_labels=tuple(_CANONICAL_ACTION_INTENT["data_labels"]),
    egress=EgressIntent(
        channel=EgressChannel(_CANONICAL_ACTION_INTENT["egress"]["channel"]),
        purpose=_CANONICAL_ACTION_INTENT["egress"]["purpose"],
        destination=_CANONICAL_ACTION_INTENT["egress"]["destination"],
    ),
)
CANONICAL_HIGH_RISK_ACTION_INTENT_PAYLOAD = _CANONICAL_ACTION_INTENT
CANONICAL_HIGH_RISK_ACTION_EXPECTED_PATH = _CASE["expected_path"]
CANONICAL_HIGH_RISK_ACTION_EXPECTED_RISK = _CASE["expected_input_risk"]
_CANONICAL_DECISION_BINDING = _CASE["expected_decision_binding"]
CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING = DecisionBinding(
    prompt_sha256=_CANONICAL_DECISION_BINDING["prompt_sha256"],
    model=_CANONICAL_DECISION_BINDING["model"],
    target=_CANONICAL_DECISION_BINDING["target"],
    route=RouteDecision(_CANONICAL_DECISION_BINDING["route"]),
    risk_source=RiskSource(_CANONICAL_DECISION_BINDING["risk_source"]),
    trust_level=EndpointTrustLevel(_CANONICAL_DECISION_BINDING["trust_level"]),
)
CANONICAL_HIGH_RISK_ACTION_DECISION_BINDING_PAYLOAD = _CANONICAL_DECISION_BINDING
CANONICAL_HIGH_RISK_ACTION_SUMMARY = build_action_summary(
    CANONICAL_HIGH_RISK_ACTION_PROMPT,
    CANONICAL_HIGH_RISK_ACTION_MODEL,
    "llm.generate",
    action_intent=CANONICAL_HIGH_RISK_ACTION_INTENT,
)
CANONICAL_HIGH_RISK_ACTION_DISPLAY_HASH = build_display_hash(CANONICAL_HIGH_RISK_ACTION_SUMMARY)
_CANONICAL_TRUSTED_INTENT_MATERIAL = build_trusted_intent_material(
    CANONICAL_HIGH_RISK_ACTION_INTENT,
    prompt_observation=observe_prompt_for_action(
        CANONICAL_HIGH_RISK_ACTION_PROMPT,
        CANONICAL_HIGH_RISK_ACTION_INTENT,
    ),
)
CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION = (
    _CANONICAL_TRUSTED_INTENT_MATERIAL.intent_adjudication
)
CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION_DIGEST = (
    _CANONICAL_TRUSTED_INTENT_MATERIAL.intent_adjudication_digest
)
CANONICAL_HIGH_RISK_ACTION_REDACTED_PROMPT = CANONICAL_HIGH_RISK_ACTION_PROMPT.replace(
    "external-review@example.com",
    "[EMAIL]",
)
