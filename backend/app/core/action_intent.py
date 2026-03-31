"""Core action-intent types shared across API and service layers."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

from backend.app.core.types import RiskLevel

MAX_ACTION_SUMMARY_UTF8_BYTES = 255
ACTION_SUMMARY_TRUNCATION_SUFFIX = "..."


class EgressChannel(StrEnum):
    """Trusted-side egress destinations."""

    LOCAL_MODEL = "local_model"
    PRIVATE_CLOUD_MODEL = "private_cloud_model"
    PUBLIC_CLOUD_MODEL = "public_cloud_model"
    EXTERNAL_RECIPIENT = "external_recipient"
    EXTERNAL_SYSTEM = "external_system"


class IntentSource(StrEnum):
    """Origin of the action-intent evidence."""

    PROVIDED = "provided"
    LEGACY_PROMPT_ONLY = "legacy_prompt_only"


class IntentDataSensitivity(StrEnum):
    """Trusted-side sensitivity basis derived from normalized data labels."""

    NONE = "none"
    DECLARED = "declared"


class PromptObservationLabel(StrEnum):
    """High-confidence prompt-side signals used for bounded intent checks."""

    CONTACT_EMAIL = "contact_email"
    PHONE_NUMBER = "phone_number"


class IntentConsistencyVerdict(StrEnum):
    """Trusted-side verdict for prompt-to-intent consistency."""

    INDETERMINATE = "indeterminate"
    MATCH = "match"
    MISMATCH = "mismatch"


class IntentAdjudicationReason(StrEnum):
    """Stable reason codes emitted by trusted-side intent adjudication."""

    NON_LOCAL_EGRESS = "non_local_egress"
    EXTERNAL_RECIPIENT = "external_recipient"
    EXTERNAL_SYSTEM = "external_system"
    DECLARED_DATA_LABELS = "declared_data_labels"
    OBSERVED_CONTACT_EMAIL = "observed_contact_email"
    OBSERVED_PHONE_NUMBER = "observed_phone_number"
    OBSERVED_PUBLIC_CLOUD_EGRESS = "observed_public_cloud_egress"
    OBSERVED_EXTERNAL_RECIPIENT = "observed_external_recipient"
    OBSERVED_EXTERNAL_SYSTEM = "observed_external_system"
    MISSING_DECLARED_CONTACT_EMAIL = "missing_declared_contact_email"
    MISSING_DECLARED_PHONE_NUMBER = "missing_declared_phone_number"
    MISSING_EGRESS_DECLARATION = "missing_egress_declaration"
    EGRESS_CHANNEL_MISMATCH = "egress_channel_mismatch"


@dataclass(frozen=True, slots=True)
class EgressIntent:
    """Structured egress intent bound into trusted approval."""

    channel: EgressChannel
    purpose: str
    destination: str | None = None


@dataclass(frozen=True, slots=True)
class ActionIntent:
    """Structured high-risk action intent."""

    action_type: str
    subject: str
    data_labels: tuple[str, ...]
    egress: EgressIntent | None = None


@dataclass(frozen=True, slots=True)
class PromptObservation:
    """Bounded prompt-side observations carried into trusted adjudication."""

    data_labels: tuple[PromptObservationLabel, ...] = ()
    egress_channel: EgressChannel | None = None


@dataclass(frozen=True, slots=True)
class IntentBinding:
    """Request-scoped intent evidence carried across confirmation flows."""

    source: IntentSource
    action_intent_summary: str
    action_intent_digest: str | None = None
    egress_intent_digest: str | None = None


@dataclass(frozen=True, slots=True)
class IntentAdjudication:
    """Trusted-side adjudication derived from normalized structured intent."""

    action_type: str
    subject: str
    egress_channel: EgressChannel | None = None
    data_sensitivity: IntentDataSensitivity = IntentDataSensitivity.NONE
    data_label_count: int = 0
    reason_codes: tuple[IntentAdjudicationReason, ...] = ()
    consistency_verdict: IntentConsistencyVerdict = IntentConsistencyVerdict.INDETERMINATE
    intent_risk: RiskLevel = RiskLevel.NORMAL


@dataclass(frozen=True, slots=True)
class TrustedIntentMaterial:
    """Canonical trusted-side intent material used across confirmation flows."""

    intent_binding: IntentBinding
    intent_adjudication: IntentAdjudication
    intent_adjudication_digest: str


def _canonical_json(payload: Mapping[str, object]) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def build_intent_adjudication_digest(adjudication: IntentAdjudication) -> str:
    payload = {
        "action_type": adjudication.action_type,
        "subject": adjudication.subject,
        "egress_channel": (
            adjudication.egress_channel.value if adjudication.egress_channel is not None else None
        ),
        "data_sensitivity": adjudication.data_sensitivity.value,
        "data_label_count": adjudication.data_label_count,
        "reason_codes": [reason.value for reason in adjudication.reason_codes],
        "consistency_verdict": adjudication.consistency_verdict.value,
        "intent_risk": adjudication.intent_risk.value,
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def validate_intent_adjudication_digest(
    adjudication: IntentAdjudication,
    digest: str,
) -> None:
    if build_intent_adjudication_digest(adjudication) != digest:
        msg = "intent_adjudication_digest does not match intent_adjudication"
        raise RuntimeError(msg)
