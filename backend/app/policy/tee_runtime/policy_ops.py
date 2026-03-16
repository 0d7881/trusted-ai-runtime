"""Policy operations exposed by the Secure World runtime."""

from __future__ import annotations

from backend.app.core.types import RiskLevel
from backend.app.policy.classifier import ClassificationResult
from backend.app.policy.redactor import RedactionResult
from backend.app.policy.tee_runtime.protocol import (
    CMD_AUDIT_SIGN,
    CMD_CLASSIFY,
    CMD_REDACT,
    HMAC_LEN,
    RISK_MAP,
    STATUS_OK,
)
from backend.app.policy.tee_runtime.transport import TASocketClient


def classify(client: TASocketClient, text: str) -> ClassificationResult:
    """Classify prompt risk inside the trusted runtime."""
    response = client.send_recv(CMD_CLASSIFY, bytes([0]) + text.encode("utf-8"))
    if len(response) < 4 or response[0] != STATUS_OK:
        msg = "CMD_CLASSIFY failed"
        raise RuntimeError(msg)

    reasons: list[str] = []
    pos = 4
    for _ in range(response[3]):
        if pos + 2 > len(response):
            break
        reason_len = (response[pos] << 8) | response[pos + 1]
        pos += 2
        if pos + reason_len > len(response):
            break
        reasons.append(response[pos : pos + reason_len].decode("utf-8", errors="replace"))
        pos += reason_len

    return ClassificationResult(
        risk_level=RISK_MAP.get(response[1], RiskLevel.NORMAL),
        reasons=reasons,
        matched_patterns=[],
    )


def redact(client: TASocketClient, text: str) -> RedactionResult:
    """Redact sensitive prompt content inside the trusted runtime."""
    response = client.send_recv(CMD_REDACT, text.encode("utf-8"))
    if len(response) < 4 or response[0] != STATUS_OK:
        msg = "CMD_REDACT failed"
        raise RuntimeError(msg)

    type_count = response[3]
    pos = 4
    redacted_types: list[str] = []
    for _ in range(type_count):
        if pos >= len(response):
            break
        type_len = response[pos]
        pos += 1
        if pos + type_len > len(response):
            break
        redacted_types.append(response[pos : pos + type_len].decode("utf-8", errors="replace"))
        pos += type_len

    return RedactionResult(
        redacted_text=response[pos:].decode("utf-8", errors="replace"),
        redaction_count=(response[1] << 8) | response[2],
        redacted_types=redacted_types,
    )


def sign_audit(client: TASocketClient, jsonl_line: str) -> str | None:
    """Sign one audit record with the Secure World key."""
    response = client.send_recv(CMD_AUDIT_SIGN, jsonl_line.encode("utf-8"))
    if len(response) < 1 + HMAC_LEN or response[0] != STATUS_OK:
        return None
    return response[1 : 1 + HMAC_LEN].hex()
