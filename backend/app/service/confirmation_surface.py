"""Projection helpers for caller-visible confirmation proof surfaces."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, cast

from backend.app.core.execution_binding import ProtectedComputeWitness
from backend.app.core.types import AttestationState, RiskLevel, RouteDecision
from backend.app.service.chat_models import ConfirmationContext
from backend.app.service.confirmation_material import (
    ConfirmationMaterial,
    confirmation_material_from_context,
)


@dataclass(frozen=True)
class ConfirmationSurface:
    """Canonical caller-visible confirmation proof projected from one context."""

    session_id: str
    capability: str
    approval_generation: int | None
    attestation_state: AttestationState
    runtime_binding_hash: str
    measurement: str | None
    evidence_type: str | None
    protected_compute_witness: ProtectedComputeWitness | None
    material: ConfirmationMaterial


def _serialize_dataclass(
    payload: object | None,
) -> dict[str, object] | None:
    if payload is None:
        return None
    return cast(dict[str, object], asdict(cast(Any, payload)))


def confirmation_surface_from_context(
    context: ConfirmationContext,
) -> ConfirmationSurface:
    """Rebuild one canonical caller-visible proof surface from internal context."""

    material = confirmation_material_from_context(context)
    if context.runtime_binding_hash is None:
        msg = "confirmation context is missing canonical runtime binding hash"
        raise RuntimeError(msg)
    protected_compute_witness = ProtectedComputeWitness.from_execution_binding(
        material.execution_binding
    )
    if protected_compute_witness is None:
        protected_compute_witness = context.protected_compute_witness
    return ConfirmationSurface(
        session_id=context.session_id,
        capability=context.capability,
        approval_generation=context.approval_generation,
        attestation_state=context.attestation_state,
        runtime_binding_hash=context.runtime_binding_hash,
        measurement=context.measurement,
        evidence_type=context.evidence_type,
        protected_compute_witness=protected_compute_witness,
        material=material,
    )


def challenge_result_payload_from_surface(
    surface: ConfirmationSurface,
    *,
    input_risk: RiskLevel,
    path: RouteDecision,
) -> dict[str, Any]:
    """Project one canonical challenge result payload from a confirmation surface."""

    material = surface.material
    return {
        "required": True,
        "available": True,
        "input_risk": input_risk,
        "path": path,
        "action_digest": material.action_digest,
        "action_summary": material.action_summary,
        "display_hash": material.display_hash,
        "approval_generation": surface.approval_generation,
        "runtime_binding_hash": surface.runtime_binding_hash,
        "protected_compute_witness": surface.protected_compute_witness,
        "decision_binding": material.decision_binding,
        "decision_binding_digest": material.decision_binding_digest,
        "intent_binding": material.intent_binding,
        "execution_binding": material.execution_binding,
        "execution_binding_digest": material.execution_binding_digest,
        "intent_adjudication": material.intent_adjudication,
        "intent_adjudication_digest": material.intent_adjudication_digest,
        "session_id": surface.session_id,
        "capability": surface.capability,
        "target": material.target,
        "attestation_state": surface.attestation_state,
        "measurement": surface.measurement,
        "evidence_type": surface.evidence_type,
    }


def confirmation_required_detail_from_surface(
    surface: ConfirmationSurface,
    *,
    message: str,
) -> dict[str, Any]:
    material = surface.material
    return {
        "message": message,
        "target": material.target,
        "action_digest": material.action_digest,
        "action_summary": material.action_summary,
        "display_hash": material.display_hash,
        "approval_generation": surface.approval_generation,
        "runtime_binding_hash": surface.runtime_binding_hash,
        "protected_compute_witness": _serialize_dataclass(surface.protected_compute_witness),
        "decision_binding": _serialize_dataclass(material.decision_binding),
        "decision_binding_digest": material.decision_binding_digest,
        "intent_binding": _serialize_dataclass(material.intent_binding),
        "execution_binding": _serialize_dataclass(material.execution_binding),
        "execution_binding_digest": material.execution_binding_digest,
        "intent_adjudication": _serialize_dataclass(material.intent_adjudication),
        "intent_adjudication_digest": material.intent_adjudication_digest,
        "session_id": surface.session_id,
        "capability": surface.capability,
        "attestation_state": surface.attestation_state,
        "measurement": surface.measurement,
        "evidence_type": surface.evidence_type,
    }


def approve_result_payload_from_surface(
    surface: ConfirmationSurface,
    *,
    confirmation_token: str,
) -> dict[str, Any]:
    """Project one canonical approval result payload from a confirmation surface."""

    material = surface.material
    return {
        "session_id": surface.session_id,
        "action_digest": material.action_digest,
        "display_hash": material.display_hash,
        "confirmation_token": confirmation_token,
        "attestation_state": surface.attestation_state,
        "measurement": surface.measurement,
        "approval_generation": surface.approval_generation,
        "runtime_binding_hash": surface.runtime_binding_hash,
        "protected_compute_witness": surface.protected_compute_witness,
        "decision_binding": material.decision_binding,
        "decision_binding_digest": material.decision_binding_digest,
        "intent_binding": material.intent_binding,
        "execution_binding": material.execution_binding,
        "execution_binding_digest": material.execution_binding_digest,
    }


__all__ = [
    "ConfirmationSurface",
    "approve_result_payload_from_surface",
    "challenge_result_payload_from_surface",
    "confirmation_required_detail_from_surface",
    "confirmation_surface_from_context",
]
