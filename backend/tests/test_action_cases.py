"""Tests for canonical action-case truth sources."""

from __future__ import annotations

import json
from pathlib import Path

from backend.app.core.action_intent import ActionIntent, EgressChannel, EgressIntent
from backend.app.core.input_limits import (
    MAX_ACTION_SUBJECT_UTF8_BYTES,
    MAX_EGRESS_PURPOSE_UTF8_BYTES,
)
from backend.app.service.action_intent import (
    build_trusted_intent_material,
    observe_prompt_for_action,
)
from backend.tests.support.action_cases import (
    CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION,
)

CASE_PATH = (
    Path(__file__).resolve().parents[2]
    / "sample_data"
    / "action_cases"
    / "canonical_high_risk_action_approval.json"
)
LONG_CASE_PATH = CASE_PATH.with_name("long_structured_intent_approval.json")


def test_canonical_case_declares_execution_binding_expectations() -> None:
    case = json.loads(CASE_PATH.read_text(encoding="utf-8"))

    assert case["expected_execution_binding"] == {
        "mode": "prompt_inference",
        "input_origin": "prompt",
        "protected_components": ["risk_encoder", "risk_head"],
        "buffer_epoch_required": False,
    }


def test_canonical_case_expected_intent_adjudication_matches_runtime_truth() -> None:
    case = json.loads(CASE_PATH.read_text(encoding="utf-8"))
    expected = case["expected_intent_adjudication"]

    assert expected["action_type"] == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION.action_type
    assert expected["subject"] == CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION.subject
    assert expected["egress_channel"] == (
        CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION.egress_channel.value
    )
    assert expected["data_sensitivity"] == (
        CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION.data_sensitivity.value
    )
    assert expected["data_label_count"] == (
        CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION.data_label_count
    )
    assert expected["reason_codes"] == [
        reason.value for reason in CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION.reason_codes
    ]
    assert expected["consistency_verdict"] == (
        CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION.consistency_verdict.value
    )
    assert expected["intent_risk"] == (
        CANONICAL_HIGH_RISK_ACTION_INTENT_ADJUDICATION.intent_risk.value
    )


def test_long_structured_case_expected_intent_adjudication_matches_runtime_truth() -> None:
    case = json.loads(LONG_CASE_PATH.read_text(encoding="utf-8"))
    action_intent_payload = case["action_intent"]
    action_intent = ActionIntent(
        action_type=action_intent_payload["action_type"],
        subject=action_intent_payload["subject"],
        data_labels=tuple(action_intent_payload["data_labels"]),
        egress=EgressIntent(
            channel=EgressChannel(action_intent_payload["egress"]["channel"]),
            purpose=action_intent_payload["egress"]["purpose"],
            destination=action_intent_payload["egress"]["destination"],
        ),
    )
    expected = case["expected_intent_adjudication"]
    trusted_material = build_trusted_intent_material(
        action_intent,
        prompt_observation=observe_prompt_for_action(case["prompt"], action_intent),
    )

    assert len(action_intent.subject.encode("utf-8")) <= MAX_ACTION_SUBJECT_UTF8_BYTES
    assert len(action_intent.egress.purpose.encode("utf-8")) <= MAX_EGRESS_PURPOSE_UTF8_BYTES
    assert expected["action_type"] == trusted_material.intent_adjudication.action_type
    assert expected["subject"] == trusted_material.intent_adjudication.subject
    assert expected["egress_channel"] == (trusted_material.intent_adjudication.egress_channel.value)
    assert expected["data_sensitivity"] == (
        trusted_material.intent_adjudication.data_sensitivity.value
    )
    assert expected["data_label_count"] == (trusted_material.intent_adjudication.data_label_count)
    assert expected["reason_codes"] == [
        reason.value for reason in trusted_material.intent_adjudication.reason_codes
    ]
    assert expected["consistency_verdict"] == (
        trusted_material.intent_adjudication.consistency_verdict.value
    )
    assert expected["intent_risk"] == (trusted_material.intent_adjudication.intent_risk.value)
