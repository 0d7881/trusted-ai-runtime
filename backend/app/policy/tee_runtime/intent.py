"""Trusted-side structured intent helpers for the Secure World runtime."""

from __future__ import annotations

from collections.abc import Mapping

from backend.app.core.action_intent import (
    ActionIntent,
    EgressChannel,
    IntentAdjudication,
    IntentAdjudicationReason,
    IntentBinding,
    IntentConsistencyVerdict,
    IntentDataSensitivity,
    IntentSource,
    PromptObservation,
    TrustedIntentMaterial,
    validate_intent_adjudication_digest,
)
from backend.app.core.types import RiskLevel
from backend.app.policy.tee_runtime.protocol import CMD_EVALUATE_INTENT
from backend.app.policy.tee_runtime.transport import TASocketClient


def serialize_action_intent(
    action_intent: ActionIntent,
    *,
    prompt_observation: PromptObservation | None = None,
) -> dict[str, object]:
    request: dict[str, object] = {
        "action_type": action_intent.action_type,
        "subject": action_intent.subject,
        "data_labels": list(action_intent.data_labels),
    }
    if action_intent.egress is not None:
        request["egress"] = {
            "channel": action_intent.egress.channel.value,
            "purpose": action_intent.egress.purpose,
            "destination": action_intent.egress.destination,
        }
    if prompt_observation is not None:
        request["prompt_observation"] = {
            "data_labels": [label.value for label in prompt_observation.data_labels],
            "egress_channel": (
                prompt_observation.egress_channel.value
                if prompt_observation.egress_channel is not None
                else None
            ),
        }
    return request


def serialize_intent_adjudication(
    intent_adjudication: IntentAdjudication,
) -> dict[str, object]:
    return {
        "action_type": intent_adjudication.action_type,
        "subject": intent_adjudication.subject,
        "egress_channel": (
            intent_adjudication.egress_channel.value
            if intent_adjudication.egress_channel is not None
            else None
        ),
        "data_sensitivity": intent_adjudication.data_sensitivity.value,
        "data_label_count": intent_adjudication.data_label_count,
        "reason_codes": [reason.value for reason in intent_adjudication.reason_codes],
        "consistency_verdict": intent_adjudication.consistency_verdict.value,
        "intent_risk": intent_adjudication.intent_risk.value,
    }


def intent_adjudication_from_mapping(
    adjudication_payload: Mapping[str, object],
) -> IntentAdjudication:
    """Parse one canonical intent adjudication object returned by the TA."""

    action_type = adjudication_payload.get("action_type")
    subject = adjudication_payload.get("subject")
    egress_channel_raw = adjudication_payload.get("egress_channel")
    data_sensitivity_raw = adjudication_payload.get("data_sensitivity")
    data_label_count_raw = adjudication_payload.get("data_label_count")
    reason_codes_raw = adjudication_payload.get("reason_codes", [])
    consistency_verdict_raw = adjudication_payload.get("consistency_verdict")
    intent_risk_raw = adjudication_payload.get("intent_risk")

    if not isinstance(action_type, str) or not isinstance(subject, str):
        msg = "TA intent_adjudication core fields are invalid"
        raise RuntimeError(msg)
    if egress_channel_raw is not None and not isinstance(egress_channel_raw, str):
        msg = "TA intent_adjudication.egress_channel is invalid"
        raise RuntimeError(msg)
    if not isinstance(data_sensitivity_raw, str):
        msg = "TA intent_adjudication.data_sensitivity is invalid"
        raise RuntimeError(msg)
    if not isinstance(data_label_count_raw, int):
        msg = "TA intent_adjudication.data_label_count is invalid"
        raise RuntimeError(msg)
    if not isinstance(reason_codes_raw, list):
        msg = "TA intent_adjudication.reason_codes is not a list"
        raise RuntimeError(msg)
    if not isinstance(consistency_verdict_raw, str):
        msg = "TA intent_adjudication.consistency_verdict is invalid"
        raise RuntimeError(msg)
    if not isinstance(intent_risk_raw, str):
        msg = "TA intent_adjudication.intent_risk is invalid"
        raise RuntimeError(msg)

    reason_codes: list[IntentAdjudicationReason] = []
    for reason in reason_codes_raw:
        if not isinstance(reason, str):
            msg = "TA intent_adjudication.reason_codes contains non-string items"
            raise RuntimeError(msg)
        reason_codes.append(IntentAdjudicationReason(reason))

    return IntentAdjudication(
        action_type=action_type,
        subject=subject,
        egress_channel=(
            EgressChannel(egress_channel_raw) if egress_channel_raw is not None else None
        ),
        data_sensitivity=IntentDataSensitivity(data_sensitivity_raw),
        data_label_count=data_label_count_raw,
        reason_codes=tuple(reason_codes),
        consistency_verdict=IntentConsistencyVerdict(consistency_verdict_raw),
        intent_risk=RiskLevel(intent_risk_raw),
    )


def parse_trusted_intent_material_response(
    response: Mapping[str, object],
) -> TrustedIntentMaterial:
    """Parse canonical trusted-side intent material returned by the TA."""

    intent_binding_payload = response.get("intent_binding")
    adjudication_payload = response["intent_adjudication"]
    if intent_binding_payload is None:
        intent_binding_payload = response
    if not isinstance(intent_binding_payload, Mapping):
        msg = "TA did not return a valid intent_binding object"
        raise RuntimeError(msg)
    if not isinstance(adjudication_payload, Mapping):
        msg = "TA did not return a valid intent_adjudication object"
        raise RuntimeError(msg)
    intent_adjudication_digest = str(response.get("intent_adjudication_digest", ""))
    if not intent_adjudication_digest:
        msg = "TA did not return intent_adjudication_digest"
        raise RuntimeError(msg)
    action_intent_summary = intent_binding_payload.get("action_intent_summary")
    if action_intent_summary is None:
        action_intent_summary = response.get("action_summary")
    if not isinstance(action_intent_summary, str):
        msg = "TA did not return action_intent_summary"
        raise RuntimeError(msg)
    intent_adjudication = intent_adjudication_from_mapping(adjudication_payload)
    validate_intent_adjudication_digest(intent_adjudication, intent_adjudication_digest)

    return TrustedIntentMaterial(
        intent_binding=IntentBinding(
            source=IntentSource.PROVIDED,
            action_intent_summary=action_intent_summary,
            action_intent_digest=str(intent_binding_payload["action_intent_digest"]),
            egress_intent_digest=(
                str(intent_binding_payload["egress_intent_digest"])
                if intent_binding_payload.get("egress_intent_digest") is not None
                else None
            ),
        ),
        intent_adjudication=intent_adjudication,
        intent_adjudication_digest=intent_adjudication_digest,
    )


def evaluate_action_intent(
    client: TASocketClient,
    action_intent: ActionIntent,
    *,
    prompt_observation: PromptObservation | None = None,
) -> TrustedIntentMaterial:
    """Return canonical trusted-side material for one structured action intent."""

    response = client.request_json(
        CMD_EVALUATE_INTENT,
        serialize_action_intent(
            action_intent,
            prompt_observation=prompt_observation,
        ),
    )
    return parse_trusted_intent_material_response(response)
