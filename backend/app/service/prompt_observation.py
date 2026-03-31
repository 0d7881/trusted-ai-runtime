"""Bounded prompt observation helpers for structured intent checks."""

from __future__ import annotations

import re

from backend.app.core.action_intent import EgressChannel, PromptObservation, PromptObservationLabel

_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d[\d\s-]{8,}\d)(?!\d)")
_PUBLIC_CLOUD_PATTERNS = (
    re.compile(r"\bcloud model\b", re.IGNORECASE),
    re.compile(r"\bpublic cloud\b", re.IGNORECASE),
    re.compile(r"\bremote llm\b", re.IGNORECASE),
    re.compile(r"云端模型"),
    re.compile(r"公有云模型"),
)
_EXTERNAL_RECIPIENT_PATTERNS = (
    re.compile(r"mailto:", re.IGNORECASE),
    re.compile(r"\bsend to\b", re.IGNORECASE),
    re.compile(r"\bshare with\b", re.IGNORECASE),
    re.compile(r"发送给"),
    re.compile(r"发给"),
)
_EXTERNAL_SYSTEM_PATTERNS = (
    re.compile(r"\bexternal system\b", re.IGNORECASE),
    re.compile(r"\bthird[- ]party system\b", re.IGNORECASE),
    re.compile(r"\bwebhook\b", re.IGNORECASE),
    re.compile(r"第三方系统"),
    re.compile(r"外部系统"),
)


def observe_prompt(prompt: str) -> PromptObservation | None:
    """Return high-confidence prompt observations used for intent consistency checks."""

    labels: list[PromptObservationLabel] = []
    if _EMAIL_RE.search(prompt):
        labels.append(PromptObservationLabel.CONTACT_EMAIL)
    if _PHONE_RE.search(prompt):
        labels.append(PromptObservationLabel.PHONE_NUMBER)

    egress_channel = _detect_egress_channel(prompt)
    if not labels and egress_channel is None:
        return None
    return PromptObservation(
        data_labels=tuple(labels),
        egress_channel=egress_channel,
    )


def _detect_egress_channel(prompt: str) -> EgressChannel | None:
    if any(pattern.search(prompt) for pattern in _EXTERNAL_SYSTEM_PATTERNS):
        return EgressChannel.EXTERNAL_SYSTEM
    if _EMAIL_RE.search(prompt) and any(
        pattern.search(prompt) for pattern in _EXTERNAL_RECIPIENT_PATTERNS
    ):
        return EgressChannel.EXTERNAL_RECIPIENT
    if any(pattern.search(prompt) for pattern in _PUBLIC_CLOUD_PATTERNS):
        return EgressChannel.PUBLIC_CLOUD_MODEL
    return None
