"""Tests for chat audit evidence serialization."""

from __future__ import annotations

import json

import pytest

from backend.app.core.action_intent import IntentAdjudication, IntentBinding, IntentSource
from backend.app.core.config import Settings
from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    ExecutionMode,
    build_execution_binding_digest,
)
from backend.app.core.types import RiskLevel, RouteDecision
from backend.app.service.action_intent import build_intent_adjudication_digest
from backend.app.service.chat_audit import log_chat_event


class FakeAuditEngine:
    def sign_audit(self, message: str) -> str:
        assert '"execution_input_origin": "shared_buffer"' in message
        return "sig" * 16


async def test_log_chat_event_records_exact_execution_binding_fields(tmp_path) -> None:
    settings = Settings(audit_log_path=str(tmp_path / "audit.jsonl"))
    execution_binding = ExecutionBinding(
        mode=ExecutionMode.SHARED_BUFFER_INFERENCE,
        runtime_generation=9,
        runtime_binding_hash="ab" * 32,
        encoder_measurement="cd" * 32,
        head_measurement="ef" * 32,
        encoder_load_epoch=5,
        head_load_epoch=6,
        buffer_epoch=7,
        protected_components=("risk_head",),
    )
    intent_binding = IntentBinding(
        source=IntentSource.PROVIDED,
        action_intent_summary="share audit digest",
        action_intent_digest="78" * 32,
        egress_intent_digest="9a" * 32,
    )
    intent_adjudication = IntentAdjudication(
        action_type="share",
        subject="audit digest",
    )

    await log_chat_event(
        settings,
        FakeAuditEngine(),
        "req-audit",
        RiskLevel.SENSITIVE,
        RouteDecision.REDACT_FORWARD,
        True,
        "qwen3.5:9b",
        12.34,
        "vector handoff",
        action_digest="12" * 32,
        decision_binding_digest="34" * 32,
        intent_binding=intent_binding,
        execution_binding=execution_binding,
        execution_binding_digest=build_execution_binding_digest(execution_binding),
        execution_lineage_digest="56" * 32,
        intent_adjudication=intent_adjudication,
        intent_adjudication_digest=build_intent_adjudication_digest(intent_adjudication),
    )

    payload = json.loads((tmp_path / "audit.jsonl").read_text(encoding="utf-8").strip())

    assert payload["decision_binding_digest"] == "34" * 32
    assert payload["execution_mode"] == "shared_buffer_inference"
    assert payload["execution_input_origin"] == "shared_buffer"
    assert payload["protected_components"] == ["risk_head"]
    assert payload["execution_binding_digest"] == build_execution_binding_digest(execution_binding)
    assert payload["execution_lineage_digest"] == "56" * 32
    assert payload["intent_source"] == "provided"
    assert payload["intent_adjudication_digest"] == build_intent_adjudication_digest(
        intent_adjudication
    )
    assert payload["hmac_signature"] == "sig" * 16


async def test_log_chat_event_rejects_non_shared_buffer_lineage(tmp_path) -> None:
    settings = Settings(audit_log_path=str(tmp_path / "audit.jsonl"))
    execution_binding = ExecutionBinding(
        mode=ExecutionMode.RAW_VECTOR_INFERENCE,
        runtime_generation=9,
        runtime_binding_hash="ab" * 32,
        head_measurement="ef" * 32,
        head_load_epoch=6,
        protected_components=("risk_head",),
    )

    with pytest.raises(RuntimeError, match="shared-buffer"):
        await log_chat_event(
            settings,
            FakeAuditEngine(),
            "req-audit",
            RiskLevel.SENSITIVE,
            RouteDecision.REDACT_FORWARD,
            True,
            "qwen3.5:9b",
            12.34,
            "vector handoff",
            execution_binding=execution_binding,
            execution_binding_digest=build_execution_binding_digest(execution_binding),
            execution_lineage_digest="56" * 32,
            intent_binding=IntentBinding(
                source=IntentSource.PROVIDED,
                action_intent_summary="share audit digest",
                action_intent_digest="78" * 32,
                egress_intent_digest="9a" * 32,
            ),
            intent_adjudication=IntentAdjudication(
                action_type="share",
                subject="audit digest",
            ),
            intent_adjudication_digest="bc" * 32,
        )


async def test_log_chat_event_rejects_lineage_without_structured_intent(tmp_path) -> None:
    settings = Settings(audit_log_path=str(tmp_path / "audit.jsonl"))
    execution_binding = ExecutionBinding(
        mode=ExecutionMode.SHARED_BUFFER_INFERENCE,
        runtime_generation=9,
        runtime_binding_hash="ab" * 32,
        encoder_measurement="cd" * 32,
        head_measurement="ef" * 32,
        encoder_load_epoch=5,
        head_load_epoch=6,
        buffer_epoch=7,
        protected_components=("risk_head",),
    )

    with pytest.raises(RuntimeError, match="structured intent evidence"):
        await log_chat_event(
            settings,
            FakeAuditEngine(),
            "req-audit",
            RiskLevel.SENSITIVE,
            RouteDecision.REDACT_FORWARD,
            True,
            "qwen3.5:9b",
            12.34,
            "vector handoff",
            execution_binding=execution_binding,
            execution_binding_digest=build_execution_binding_digest(execution_binding),
            execution_lineage_digest="56" * 32,
        )


async def test_log_chat_event_rejects_invalid_shared_buffer_mode_origin_pair(tmp_path) -> None:
    settings = Settings(audit_log_path=str(tmp_path / "audit.jsonl"))
    execution_binding = ExecutionBinding(
        mode=ExecutionMode.SHARED_BUFFER_INFERENCE,
        runtime_generation=9,
        runtime_binding_hash="ab" * 32,
        encoder_measurement="cd" * 32,
        head_measurement="ef" * 32,
        encoder_load_epoch=5,
        head_load_epoch=6,
        buffer_epoch=7,
        protected_components=("risk_head",),
    )
    object.__setattr__(execution_binding, "mode", ExecutionMode.PROMPT_INFERENCE)
    object.__setattr__(execution_binding, "input_origin", ExecutionInputOrigin.SHARED_BUFFER)
    intent_adjudication = IntentAdjudication(
        action_type="share",
        subject="audit digest",
    )

    with pytest.raises(RuntimeError, match="input_origin does not match"):
        await log_chat_event(
            settings,
            FakeAuditEngine(),
            "req-audit",
            RiskLevel.SENSITIVE,
            RouteDecision.REDACT_FORWARD,
            True,
            "qwen3.5:9b",
            12.34,
            "vector handoff",
            execution_binding=execution_binding,
            execution_binding_digest="56" * 32,
            execution_lineage_digest="78" * 32,
            intent_binding=IntentBinding(
                source=IntentSource.PROVIDED,
                action_intent_summary="share audit digest",
                action_intent_digest="78" * 32,
                egress_intent_digest="9a" * 32,
            ),
            intent_adjudication=intent_adjudication,
            intent_adjudication_digest=build_intent_adjudication_digest(intent_adjudication),
        )


async def test_log_chat_event_rejects_execution_binding_digest_mismatch(tmp_path) -> None:
    settings = Settings(audit_log_path=str(tmp_path / "audit.jsonl"))
    execution_binding = ExecutionBinding(
        mode=ExecutionMode.SHARED_BUFFER_INFERENCE,
        runtime_generation=9,
        runtime_binding_hash="ab" * 32,
        encoder_measurement="cd" * 32,
        head_measurement="ef" * 32,
        encoder_load_epoch=5,
        head_load_epoch=6,
        buffer_epoch=7,
        protected_components=("risk_head",),
    )
    intent_adjudication = IntentAdjudication(
        action_type="share",
        subject="audit digest",
    )

    with pytest.raises(RuntimeError, match="execution_binding_digest does not match"):
        await log_chat_event(
            settings,
            FakeAuditEngine(),
            "req-audit",
            RiskLevel.SENSITIVE,
            RouteDecision.REDACT_FORWARD,
            True,
            "qwen3.5:9b",
            12.34,
            "vector handoff",
            execution_binding=execution_binding,
            execution_binding_digest="56" * 32,
            execution_lineage_digest="78" * 32,
            intent_binding=IntentBinding(
                source=IntentSource.PROVIDED,
                action_intent_summary="share audit digest",
                action_intent_digest="78" * 32,
                egress_intent_digest="9a" * 32,
            ),
            intent_adjudication=intent_adjudication,
            intent_adjudication_digest=build_intent_adjudication_digest(intent_adjudication),
        )


async def test_log_chat_event_rejects_intent_adjudication_digest_mismatch(tmp_path) -> None:
    settings = Settings(audit_log_path=str(tmp_path / "audit.jsonl"))
    execution_binding = ExecutionBinding(
        mode=ExecutionMode.SHARED_BUFFER_INFERENCE,
        runtime_generation=9,
        runtime_binding_hash="ab" * 32,
        encoder_measurement="cd" * 32,
        head_measurement="ef" * 32,
        encoder_load_epoch=5,
        head_load_epoch=6,
        buffer_epoch=7,
        protected_components=("risk_head",),
    )
    intent_adjudication = IntentAdjudication(
        action_type="share",
        subject="audit digest",
    )

    with pytest.raises(RuntimeError, match="intent_adjudication_digest does not match"):
        await log_chat_event(
            settings,
            FakeAuditEngine(),
            "req-audit",
            RiskLevel.SENSITIVE,
            RouteDecision.REDACT_FORWARD,
            True,
            "qwen3.5:9b",
            12.34,
            "vector handoff",
            execution_binding=execution_binding,
            execution_binding_digest=build_execution_binding_digest(execution_binding),
            execution_lineage_digest="78" * 32,
            intent_binding=IntentBinding(
                source=IntentSource.PROVIDED,
                action_intent_summary="share audit digest",
                action_intent_digest="78" * 32,
                egress_intent_digest="9a" * 32,
            ),
            intent_adjudication=intent_adjudication,
            intent_adjudication_digest="56" * 32,
        )
