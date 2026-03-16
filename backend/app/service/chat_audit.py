"""Audit helpers for the chat pipeline."""

from __future__ import annotations

import json
import re
from dataclasses import asdict

from backend.app.audit.logger import AuditEvent, AuditLogger, hash_prompt
from backend.app.core.action_intent import (
    IntentAdjudication,
    IntentBinding,
    IntentSource,
    validate_intent_adjudication_digest,
)
from backend.app.core.config import Settings
from backend.app.core.execution_binding import (
    ExecutionBinding,
    ExecutionInputOrigin,
    ExecutionMode,
    build_execution_binding_digest,
    validate_execution_binding_contract,
)
from backend.app.core.types import RiskLevel, RouteDecision
from backend.app.policy.engine import PolicyEngine

_HEX_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


def _validate_execution_lineage_evidence(
    execution_binding: ExecutionBinding | None,
    execution_binding_digest: str | None,
    execution_lineage_digest: str | None,
    intent_binding: IntentBinding | None,
    intent_adjudication: IntentAdjudication | None,
    intent_adjudication_digest: str | None,
) -> None:
    if execution_lineage_digest is None:
        return
    if execution_binding is None:
        msg = "execution_lineage_digest requires execution_binding"
        raise RuntimeError(msg)
    validate_execution_binding_contract(execution_binding)
    if execution_binding.mode != ExecutionMode.SHARED_BUFFER_INFERENCE:
        msg = "execution_lineage_digest is only valid for shared-buffer execution mode"
        raise RuntimeError(msg)
    if execution_binding.input_origin != ExecutionInputOrigin.SHARED_BUFFER:
        msg = "execution_lineage_digest is only valid for shared-buffer execution evidence"
        raise RuntimeError(msg)
    if execution_binding_digest is None:
        msg = "execution_lineage_digest requires execution_binding_digest"
        raise RuntimeError(msg)
    if build_execution_binding_digest(execution_binding) != execution_binding_digest:
        msg = "execution_binding_digest does not match execution_binding"
        raise RuntimeError(msg)
    if intent_binding is None or intent_binding.source != IntentSource.PROVIDED:
        msg = "execution_lineage_digest requires provided structured intent evidence"
        raise RuntimeError(msg)
    if intent_adjudication is None:
        msg = "execution_lineage_digest requires intent_adjudication"
        raise RuntimeError(msg)
    if intent_adjudication_digest is None:
        msg = "execution_lineage_digest requires intent_adjudication_digest"
        raise RuntimeError(msg)
    validate_intent_adjudication_digest(intent_adjudication, intent_adjudication_digest)
    if not _HEX_DIGEST_RE.fullmatch(execution_lineage_digest):
        msg = "execution_lineage_digest must be a canonical hex digest"
        raise RuntimeError(msg)


async def log_chat_event(
    settings: Settings,
    engine: PolicyEngine,
    request_id: str,
    risk_level: RiskLevel,
    route: RouteDecision,
    redaction_applied: bool,
    model: str,
    elapsed_ms: float,
    prompt: str,
    *,
    action_digest: str | None = None,
    decision_binding_digest: str | None = None,
    intent_binding: IntentBinding | None = None,
    execution_binding: ExecutionBinding | None = None,
    execution_binding_digest: str | None = None,
    execution_lineage_digest: str | None = None,
    intent_adjudication: IntentAdjudication | None = None,
    intent_adjudication_digest: str | None = None,
) -> None:
    """Append one audited chat event, signing it when the engine supports it."""
    audit = AuditLogger(settings.audit_log_path)
    _validate_execution_lineage_evidence(
        execution_binding,
        execution_binding_digest,
        execution_lineage_digest,
        intent_binding,
        intent_adjudication,
        intent_adjudication_digest,
    )
    execution_input_origin = None
    if execution_binding is not None:
        execution_input_origin = execution_binding.input_origin
        if execution_input_origin is None:
            msg = "execution_binding.input_origin must be canonicalized before audit logging"
            raise RuntimeError(msg)
    event = AuditEvent(
        timestamp=_iso_now(),
        request_id=request_id,
        risk_level=risk_level.value,
        route_decision=route.value,
        redaction_applied=redaction_applied,
        model=model,
        latency_ms=round(elapsed_ms, 2),
        prompt_hash=hash_prompt(prompt),
        prev_hash="",
        action_digest=action_digest,
        decision_binding_digest=decision_binding_digest,
        action_intent_digest=(
            intent_binding.action_intent_digest if intent_binding is not None else None
        ),
        egress_intent_digest=(
            intent_binding.egress_intent_digest if intent_binding is not None else None
        ),
        execution_binding_digest=execution_binding_digest,
        execution_lineage_digest=execution_lineage_digest,
        execution_mode=execution_binding.mode.value if execution_binding is not None else None,
        execution_input_origin=execution_input_origin.value if execution_input_origin else None,
        protected_components=(
            execution_binding.protected_components if execution_binding is not None else None
        ),
        intent_adjudication_digest=intent_adjudication_digest,
        intent_reason_codes=(
            tuple(reason.value for reason in intent_adjudication.reason_codes)
            if intent_adjudication is not None
            else None
        ),
        intent_source=intent_binding.source.value if intent_binding is not None else None,
    )
    preliminary_line = json.dumps(asdict(event), ensure_ascii=False)
    hmac_signature = engine.sign_audit(preliminary_line)
    if hmac_signature is not None:
        event.hmac_signature = hmac_signature
    await audit.log_event(event)


def _iso_now() -> str:
    from datetime import UTC, datetime

    return datetime.now(tz=UTC).isoformat()
