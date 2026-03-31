"""Tests for the hash-chain JSONL audit logger."""

import asyncio
import hashlib
import json
from dataclasses import replace

import pytest

from backend.app.audit.logger import AuditEvent, AuditLogger, hash_prompt


@pytest.fixture
def audit_logger(tmp_path):
    log_file = str(tmp_path / "audit.jsonl")
    return AuditLogger(log_file)


@pytest.fixture
def sample_event():
    return AuditEvent(
        timestamp="2026-01-01T00:00:00Z",
        request_id="req-001",
        risk_level="normal",
        route_decision="forward",
        redaction_applied=False,
        model="qwen3.5:9b",
        latency_ms=42.5,
        prompt_hash=hash_prompt("hello"),
        prev_hash="",
    )


class TestHashPrompt:
    def test_deterministic(self) -> None:
        h1 = hash_prompt("hello")
        h2 = hash_prompt("hello")
        assert h1 == h2

    def test_correct_sha256(self) -> None:
        expected = hashlib.sha256(b"hello").hexdigest()
        assert hash_prompt("hello") == expected

    def test_different_inputs(self) -> None:
        assert hash_prompt("hello") != hash_prompt("world")


class TestAuditLoggerWrite:
    async def test_creates_log_file(self, audit_logger, sample_event) -> None:
        await audit_logger.log_event(sample_event)
        log_path = audit_logger._log_path
        assert log_path.exists()

    async def test_writes_valid_jsonl(self, audit_logger, sample_event) -> None:
        await audit_logger.log_event(sample_event)
        lines = audit_logger._log_path.read_text().strip().split("\n")
        assert len(lines) == 1
        data = json.loads(lines[0])
        assert data["request_id"] == "req-001"
        assert data["risk_level"] == "normal"
        assert data["model"] == "qwen3.5:9b"

    async def test_appends_multiple_events(self, audit_logger, sample_event) -> None:
        await audit_logger.log_event(sample_event)
        sample_event.request_id = "req-002"
        await audit_logger.log_event(sample_event)
        lines = audit_logger._log_path.read_text().strip().split("\n")
        assert len(lines) == 2

    async def test_no_plaintext_prompt(self, audit_logger, sample_event) -> None:
        """Audit log must never contain the original prompt text."""
        await audit_logger.log_event(sample_event)
        content = audit_logger._log_path.read_text()
        assert "hello" not in content  # original prompt must not appear
        assert hash_prompt("hello") in content  # only the hash


class TestHashChain:
    async def test_first_event_prev_hash_is_zeros(self, audit_logger, sample_event) -> None:
        await audit_logger.log_event(sample_event)
        lines = audit_logger._log_path.read_text().strip().split("\n")
        data = json.loads(lines[0])
        assert data["prev_hash"] == "0" * 64

    async def test_chain_links_correctly(self, audit_logger, sample_event) -> None:
        await audit_logger.log_event(sample_event)

        sample_event.request_id = "req-002"
        await audit_logger.log_event(sample_event)

        lines = audit_logger._log_path.read_text().strip().split("\n")
        first_line_hash = hashlib.sha256(lines[0].encode("utf-8")).hexdigest()
        second_data = json.loads(lines[1])
        assert second_data["prev_hash"] == first_line_hash

    async def test_three_event_chain(self, audit_logger, sample_event) -> None:
        for i in range(3):
            sample_event.request_id = f"req-{i:03d}"
            await audit_logger.log_event(sample_event)

        lines = audit_logger._log_path.read_text().strip().split("\n")
        assert len(lines) == 3

        # Verify each link
        for i in range(1, len(lines)):
            prev_hash = hashlib.sha256(lines[i - 1].encode("utf-8")).hexdigest()
            current_data = json.loads(lines[i])
            assert current_data["prev_hash"] == prev_hash

    async def test_chain_survives_new_instance(self, tmp_path, sample_event) -> None:
        """Hash chain must continue correctly across AuditLogger instances."""
        log_file = str(tmp_path / "audit.jsonl")

        # Instance A writes 2 events
        logger_a = AuditLogger(log_file)
        for i in range(2):
            sample_event.request_id = f"req-a{i}"
            await logger_a.log_event(sample_event)

        # Instance B (same path) writes 1 event
        logger_b = AuditLogger(log_file)
        sample_event.request_id = "req-b0"
        await logger_b.log_event(sample_event)

        lines = (tmp_path / "audit.jsonl").read_text().strip().split("\n")
        assert len(lines) == 3

        # Third entry's prev_hash must equal SHA-256 of the second line
        second_line_hash = hashlib.sha256(lines[1].encode("utf-8")).hexdigest()
        third_data = json.loads(lines[2])
        assert third_data["prev_hash"] == second_line_hash

    async def test_concurrent_instances_append_one_linear_chain(
        self,
        tmp_path,
        sample_event,
    ) -> None:
        log_file = str(tmp_path / "audit.jsonl")

        async def write_event(request_id: str) -> None:
            event = replace(sample_event, request_id=request_id)
            await asyncio.to_thread(lambda: asyncio.run(AuditLogger(log_file).log_event(event)))

        await asyncio.gather(*(write_event(f"req-{index:03d}") for index in range(8)))

        lines = (tmp_path / "audit.jsonl").read_text().strip().split("\n")
        assert len(lines) == 8
        for index, line in enumerate(lines):
            current = json.loads(line)
            expected_prev_hash = "0" * 64
            if index > 0:
                expected_prev_hash = hashlib.sha256(lines[index - 1].encode("utf-8")).hexdigest()
            assert current["prev_hash"] == expected_prev_hash


class TestAuditLoggerInit:
    def test_creates_parent_directory(self, tmp_path) -> None:
        log_path = str(tmp_path / "deep" / "nested" / "audit.jsonl")
        _logger = AuditLogger(log_path)
        assert (tmp_path / "deep" / "nested").is_dir()

    async def test_error_field_optional(self, audit_logger) -> None:
        event = AuditEvent(
            timestamp="2026-01-01T00:00:00Z",
            request_id="req-err",
            risk_level="blocked",
            route_decision="reject",
            redaction_applied=False,
            model="qwen3.5:9b",
            latency_ms=1.0,
            prompt_hash=hash_prompt("bad"),
            prev_hash="",
            error="LLM unavailable",
        )
        await audit_logger.log_event(event)
        lines = audit_logger._log_path.read_text().strip().split("\n")
        data = json.loads(lines[0])
        assert data["error"] == "LLM unavailable"

    async def test_intent_adjudication_fields_are_serialized(self, audit_logger) -> None:
        event = AuditEvent(
            timestamp="2026-01-01T00:00:00Z",
            request_id="req-intent",
            risk_level="sensitive",
            route_decision="redact_forward",
            redaction_applied=True,
            model="qwen3.5:9b",
            latency_ms=3.5,
            prompt_hash=hash_prompt("share package"),
            prev_hash="",
            action_digest="ab" * 32,
            decision_binding_digest="56" * 32,
            action_intent_digest="cd" * 32,
            egress_intent_digest="ef" * 32,
            execution_binding_digest="34" * 32,
            execution_lineage_digest="56" * 32,
            execution_mode="shared_buffer_inference",
            execution_input_origin="shared_buffer",
            protected_components=("risk_head",),
            intent_adjudication_digest="12" * 32,
            intent_reason_codes=("non_local_egress", "declared_data_labels"),
            intent_source="provided",
        )

        await audit_logger.log_event(event)
        data = json.loads(audit_logger._log_path.read_text().strip())

        assert data["decision_binding_digest"] == "56" * 32
        assert data["execution_binding_digest"] == "34" * 32
        assert data["execution_lineage_digest"] == "56" * 32
        assert data["execution_mode"] == "shared_buffer_inference"
        assert data["execution_input_origin"] == "shared_buffer"
        assert data["protected_components"] == ["risk_head"]
        assert data["intent_adjudication_digest"] == "12" * 32
        assert data["intent_reason_codes"] == [
            "non_local_egress",
            "declared_data_labels",
        ]
