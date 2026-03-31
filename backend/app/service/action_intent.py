"""Helpers for canonical action-intent binding."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Protocol

from backend.app.core.action_intent import (
    ACTION_SUMMARY_TRUNCATION_SUFFIX,
    MAX_ACTION_SUMMARY_UTF8_BYTES,
    ActionIntent,
    EgressChannel,
    EgressIntent,
    IntentAdjudication,
    IntentAdjudicationReason,
    IntentBinding,
    IntentConsistencyVerdict,
    IntentDataSensitivity,
    IntentSource,
    PromptObservation,
    PromptObservationLabel,
    TrustedIntentMaterial,
    build_intent_adjudication_digest,
)
from backend.app.core.types import RiskLevel
from backend.app.service.prompt_observation import observe_prompt


class TrustedIntentEngine(Protocol):
    def supports_trusted_intent_evaluation(self) -> bool: ...

    def evaluate_action_intent(
        self,
        action_intent: ActionIntent,
        *,
        prompt_observation: PromptObservation | None = None,
    ) -> TrustedIntentMaterial: ...


def _normalize_text(value: str) -> str:
    return " ".join(value.split())


def _normalize_labels(labels: tuple[str, ...]) -> tuple[str, ...]:
    normalized = {_normalize_text(label) for label in labels if _normalize_text(label)}
    return tuple(sorted(normalized))


def normalize_egress_intent(egress: EgressIntent) -> EgressIntent:
    """Return a canonical egress intent."""

    destination = _normalize_text(egress.destination) if egress.destination else None
    return EgressIntent(
        channel=egress.channel,
        purpose=_normalize_text(egress.purpose),
        destination=destination or None,
    )


def normalize_action_intent(action_intent: ActionIntent) -> ActionIntent:
    """Return a canonical action intent."""

    return ActionIntent(
        action_type=_normalize_text(action_intent.action_type),
        subject=_normalize_text(action_intent.subject),
        data_labels=_normalize_labels(action_intent.data_labels),
        egress=normalize_egress_intent(action_intent.egress) if action_intent.egress else None,
    )


def _canonical_json(payload: Mapping[str, object]) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def truncate_action_summary(summary: str) -> str:
    """Return a UTF-8-byte-bounded action summary."""

    if len(summary.encode("utf-8")) <= MAX_ACTION_SUMMARY_UTF8_BYTES:
        return summary

    suffix_budget = len(ACTION_SUMMARY_TRUNCATION_SUFFIX.encode("utf-8"))
    content_budget = MAX_ACTION_SUMMARY_UTF8_BYTES - suffix_budget
    parts: list[str] = []
    used = 0
    for char in summary:
        char_size = len(char.encode("utf-8"))
        if used + char_size > content_budget:
            break
        parts.append(char)
        used += char_size
    return "".join(parts).rstrip() + ACTION_SUMMARY_TRUNCATION_SUFFIX


def _action_intent_payload(action_intent: ActionIntent) -> dict[str, object]:
    normalized = normalize_action_intent(action_intent)
    payload: dict[str, object] = {
        "action_type": normalized.action_type,
        "subject": normalized.subject,
        "data_labels": list(normalized.data_labels),
    }
    if normalized.egress is not None:
        payload["egress"] = {
            "channel": normalized.egress.channel.value,
            "purpose": normalized.egress.purpose,
            "destination": normalized.egress.destination,
        }
    return payload


def _intent_reason_codes(normalized: ActionIntent) -> tuple[IntentAdjudicationReason, ...]:
    reasons: list[IntentAdjudicationReason] = []
    egress_channel = normalized.egress.channel if normalized.egress is not None else None
    if egress_channel is not None and egress_channel != EgressChannel.LOCAL_MODEL:
        reasons.append(IntentAdjudicationReason.NON_LOCAL_EGRESS)
    if egress_channel == EgressChannel.EXTERNAL_RECIPIENT:
        reasons.append(IntentAdjudicationReason.EXTERNAL_RECIPIENT)
    elif egress_channel == EgressChannel.EXTERNAL_SYSTEM:
        reasons.append(IntentAdjudicationReason.EXTERNAL_SYSTEM)
    if normalized.data_labels:
        reasons.append(IntentAdjudicationReason.DECLARED_DATA_LABELS)
    return tuple(reasons)


def _append_reason(
    reasons: list[IntentAdjudicationReason],
    reason: IntentAdjudicationReason,
) -> None:
    if reason not in reasons:
        reasons.append(reason)


def _declares_label(
    labels: tuple[str, ...],
    observation_label: PromptObservationLabel,
) -> bool:
    alias_map = {
        PromptObservationLabel.CONTACT_EMAIL: {
            "contact_email",
            "email",
            "email_address",
            "recipient_email",
        },
        PromptObservationLabel.PHONE_NUMBER: {
            "phone",
            "phone_number",
            "contact_phone",
            "contact_phone_number",
        },
    }
    return any(label in alias_map[observation_label] for label in labels)


def _observed_reason_for_channel(egress_channel: EgressChannel) -> IntentAdjudicationReason:
    if egress_channel == EgressChannel.PUBLIC_CLOUD_MODEL:
        return IntentAdjudicationReason.OBSERVED_PUBLIC_CLOUD_EGRESS
    if egress_channel == EgressChannel.EXTERNAL_RECIPIENT:
        return IntentAdjudicationReason.OBSERVED_EXTERNAL_RECIPIENT
    return IntentAdjudicationReason.OBSERVED_EXTERNAL_SYSTEM


def _consistency_analysis(
    normalized: ActionIntent,
    prompt_observation: PromptObservation | None,
) -> tuple[IntentConsistencyVerdict, tuple[IntentAdjudicationReason, ...]]:
    reasons = list(_intent_reason_codes(normalized))
    if prompt_observation is None:
        return IntentConsistencyVerdict.INDETERMINATE, tuple(reasons)

    mismatch = False
    observed = False
    for observed_label in prompt_observation.data_labels:
        observed = True
        if observed_label == PromptObservationLabel.CONTACT_EMAIL:
            _append_reason(reasons, IntentAdjudicationReason.OBSERVED_CONTACT_EMAIL)
            if not _declares_label(normalized.data_labels, observed_label):
                _append_reason(reasons, IntentAdjudicationReason.MISSING_DECLARED_CONTACT_EMAIL)
                mismatch = True
            continue
        _append_reason(reasons, IntentAdjudicationReason.OBSERVED_PHONE_NUMBER)
        if not _declares_label(normalized.data_labels, observed_label):
            _append_reason(reasons, IntentAdjudicationReason.MISSING_DECLARED_PHONE_NUMBER)
            mismatch = True

    observed_egress = prompt_observation.egress_channel
    if observed_egress is not None:
        observed = True
        _append_reason(reasons, _observed_reason_for_channel(observed_egress))
        declared_egress = normalized.egress.channel if normalized.egress is not None else None
        if declared_egress is None:
            _append_reason(reasons, IntentAdjudicationReason.MISSING_EGRESS_DECLARATION)
            mismatch = True
        elif declared_egress != observed_egress:
            _append_reason(reasons, IntentAdjudicationReason.EGRESS_CHANNEL_MISMATCH)
            mismatch = True

    if mismatch:
        return IntentConsistencyVerdict.MISMATCH, tuple(reasons)
    if observed:
        return IntentConsistencyVerdict.MATCH, tuple(reasons)
    return IntentConsistencyVerdict.INDETERMINATE, tuple(reasons)


def build_intent_adjudication(
    action_intent: ActionIntent,
    *,
    prompt_observation: PromptObservation | None = None,
) -> IntentAdjudication:
    """Build a stable trusted-side adjudication from structured intent."""

    normalized = normalize_action_intent(action_intent)
    egress_channel = normalized.egress.channel if normalized.egress is not None else None
    consistency_verdict, reason_codes = _consistency_analysis(
        normalized,
        prompt_observation,
    )
    intent_risk = RiskLevel.NORMAL
    if egress_channel in (
        EgressChannel.EXTERNAL_RECIPIENT,
        EgressChannel.EXTERNAL_SYSTEM,
    ) or (
        egress_channel is not None
        and egress_channel != EgressChannel.LOCAL_MODEL
        and normalized.data_labels
    ):
        intent_risk = RiskLevel.SENSITIVE
    return IntentAdjudication(
        action_type=normalized.action_type,
        subject=normalized.subject,
        egress_channel=egress_channel,
        data_sensitivity=(
            IntentDataSensitivity.DECLARED if normalized.data_labels else IntentDataSensitivity.NONE
        ),
        data_label_count=len(normalized.data_labels),
        reason_codes=reason_codes,
        consistency_verdict=consistency_verdict,
        intent_risk=intent_risk,
    )


def build_trusted_intent_material(
    action_intent: ActionIntent,
    *,
    prompt_observation: PromptObservation | None = None,
) -> TrustedIntentMaterial:
    """Build canonical trusted-side intent material from one structured action."""

    normalized = normalize_action_intent(action_intent)
    intent_binding = IntentBinding(
        source=IntentSource.PROVIDED,
        action_intent_summary=build_action_intent_summary(normalized),
        action_intent_digest=build_action_intent_digest(normalized),
        egress_intent_digest=build_egress_intent_digest(normalized),
    )
    intent_adjudication = build_intent_adjudication(
        normalized,
        prompt_observation=prompt_observation,
    )
    return TrustedIntentMaterial(
        intent_binding=intent_binding,
        intent_adjudication=intent_adjudication,
        intent_adjudication_digest=build_intent_adjudication_digest(intent_adjudication),
    )


def build_action_intent_summary(action_intent: ActionIntent) -> str:
    """Build a stable user-visible summary for one structured action intent."""

    normalized = normalize_action_intent(action_intent)
    labels = ", ".join(normalized.data_labels) if normalized.data_labels else "none"
    if normalized.egress is None:
        summary = f"{normalized.action_type}: {normalized.subject} [data_labels: {labels}]"
        return truncate_action_summary(summary)
    summary = (
        f"{normalized.action_type}: {normalized.subject} "
        f"[data_labels: {labels}] -> {normalized.egress.channel.value} "
        f"({normalized.egress.purpose})"
    )
    return truncate_action_summary(summary)


def build_action_intent_digest(action_intent: ActionIntent) -> str:
    """Build a stable digest for one structured action intent."""

    payload = _action_intent_payload(action_intent)
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def build_egress_intent_digest(action_intent: ActionIntent) -> str | None:
    """Build a stable digest for the egress sub-object when present."""

    normalized = normalize_action_intent(action_intent)
    if normalized.egress is None:
        return None
    payload = {
        "channel": normalized.egress.channel.value,
        "purpose": normalized.egress.purpose,
        "destination": normalized.egress.destination,
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def build_intent_binding(
    action_summary: str,
    *,
    action_intent: ActionIntent | None,
) -> IntentBinding:
    """Build the request-scoped intent binding."""

    if action_intent is None:
        return IntentBinding(
            source=IntentSource.LEGACY_PROMPT_ONLY,
            action_intent_summary=action_summary,
        )
    return build_trusted_intent_material(action_intent).intent_binding


def resolve_trusted_intent_material(
    engine: TrustedIntentEngine,
    action_intent: ActionIntent | None,
    *,
    prompt_observation: PromptObservation | None = None,
) -> TrustedIntentMaterial | None:
    """Resolve canonical intent material from the active engine or local fallback."""

    if action_intent is None:
        return None
    if engine.supports_trusted_intent_evaluation():
        return engine.evaluate_action_intent(
            action_intent,
            prompt_observation=prompt_observation,
        )
    return build_trusted_intent_material(
        action_intent,
        prompt_observation=prompt_observation,
    )


def observe_prompt_for_action(
    prompt: str,
    action_intent: ActionIntent | None,
) -> PromptObservation | None:
    """Return prompt observation only when structured intent is present."""

    if action_intent is None:
        return None
    return observe_prompt(prompt)
