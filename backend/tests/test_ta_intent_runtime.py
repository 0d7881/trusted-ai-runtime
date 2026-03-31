"""Tests for Secure World structured intent evaluation helpers."""

import pytest

from backend.app.core.action_intent import (
    ActionIntent,
    EgressChannel,
    EgressIntent,
    build_intent_adjudication_digest,
)
from backend.app.policy.tee_runtime.intent import (
    evaluate_action_intent,
    intent_adjudication_from_mapping,
)
from backend.app.policy.tee_runtime.protocol import CMD_EVALUATE_INTENT


class FakeTAClient:
    def __init__(self) -> None:
        self.last_cmd: int | None = None
        self.last_payload: dict[str, object] | None = None

    def request_json(self, cmd: int, payload: dict[str, object]) -> dict[str, object]:
        self.last_cmd = cmd
        self.last_payload = payload
        intent_adjudication = {
            "action_type": "prepare_external_approval_summary",
            "subject": "incident review share package",
            "egress_channel": "public_cloud_model",
            "data_sensitivity": "declared",
            "data_label_count": 2,
            "reason_codes": [
                "non_local_egress",
                "declared_data_labels",
            ],
            "consistency_verdict": "indeterminate",
            "intent_risk": "sensitive",
        }
        return {
            "action_summary": "trusted summary from secure world",
            "action_intent_digest": "ab" * 32,
            "egress_intent_digest": "cd" * 32,
            "intent_adjudication": intent_adjudication,
            "intent_adjudication_digest": build_intent_adjudication_digest(
                intent_adjudication_from_mapping(intent_adjudication)
            ),
        }


class MismatchedDigestTAClient(FakeTAClient):
    def request_json(self, cmd: int, payload: dict[str, object]) -> dict[str, object]:
        response = super().request_json(cmd, payload)
        response["intent_adjudication_digest"] = "00" * 32
        return response


def test_evaluate_action_intent_serializes_request_and_parses_response() -> None:
    client = FakeTAClient()
    action_intent = ActionIntent(
        action_type="prepare_external_approval_summary",
        subject="incident review share package",
        data_labels=("customer_impact", "contact_email"),
        egress=EgressIntent(
            channel=EgressChannel.PUBLIC_CLOUD_MODEL,
            purpose="draft customer-safe summary",
            destination="cloud_llm:qwen3.5:9b",
        ),
    )

    material = evaluate_action_intent(client, action_intent)

    assert client.last_cmd == CMD_EVALUATE_INTENT
    assert client.last_payload == {
        "action_type": "prepare_external_approval_summary",
        "subject": "incident review share package",
        "data_labels": ["customer_impact", "contact_email"],
        "egress": {
            "channel": "public_cloud_model",
            "purpose": "draft customer-safe summary",
            "destination": "cloud_llm:qwen3.5:9b",
        },
    }
    assert material.intent_binding.action_intent_summary == "trusted summary from secure world"
    assert material.intent_binding.action_intent_digest == "ab" * 32
    assert material.intent_binding.egress_intent_digest == "cd" * 32
    assert material.intent_adjudication.action_type == "prepare_external_approval_summary"
    assert material.intent_adjudication.subject == "incident review share package"
    assert material.intent_adjudication.egress_channel == EgressChannel.PUBLIC_CLOUD_MODEL
    assert material.intent_adjudication.data_label_count == 2
    assert [reason.value for reason in material.intent_adjudication.reason_codes] == [
        "non_local_egress",
        "declared_data_labels",
    ]
    assert material.intent_adjudication.consistency_verdict.value == "indeterminate"
    assert material.intent_adjudication.intent_risk.value == "sensitive"
    assert material.intent_adjudication_digest == build_intent_adjudication_digest(
        material.intent_adjudication
    )


def test_evaluate_action_intent_rejects_inconsistent_intent_adjudication_digest() -> None:
    client = MismatchedDigestTAClient()
    action_intent = ActionIntent(
        action_type="prepare_external_approval_summary",
        subject="incident review share package",
        data_labels=("customer_impact", "contact_email"),
        egress=EgressIntent(
            channel=EgressChannel.PUBLIC_CLOUD_MODEL,
            purpose="draft customer-safe summary",
            destination="cloud_llm:qwen3.5:9b",
        ),
    )

    with pytest.raises(RuntimeError, match="intent_adjudication_digest does not match"):
        evaluate_action_intent(client, action_intent)
