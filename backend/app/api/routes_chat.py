"""Chat endpoint — thin route handler."""

import uuid
from dataclasses import asdict
from typing import Any, cast

from fastapi import APIRouter, Depends, HTTPException

from backend.app.api.schemas import ChatRequest, ChatResponse
from backend.app.core.config import Settings, get_settings
from backend.app.core.types import RouteDecision
from backend.app.llm.ollama_client import LLMServiceError
from backend.app.service.chat_models import PipelineResult
from backend.app.service.confirmation_material_helpers import ConfirmationInputContractError
from backend.app.service.confirmation_surface import (
    ConfirmationSurface,
    confirmation_required_detail_from_surface,
    confirmation_surface_from_context,
)
from backend.app.service.pipeline import SecureInferenceUnavailableError, process_chat

router = APIRouter()


def _serialize_dataclass(
    payload: object | None,
) -> dict[str, object] | None:
    if payload is None:
        return None
    return cast(dict[str, object], asdict(cast(Any, payload)))


def _chat_response_from_result(
    request_id: str,
    *,
    model_name: str,
    result: PipelineResult,
    confirmation_surface: ConfirmationSurface | None,
) -> ChatResponse:
    surface = confirmation_surface
    material = surface.material if surface is not None else None
    protected_compute_witness = (
        surface.protected_compute_witness
        if surface is not None
        else result.protected_compute_witness
    )
    decision_binding = (
        material.decision_binding if material is not None else result.decision_binding
    )
    decision_binding_digest = (
        material.decision_binding_digest if material is not None else result.decision_binding_digest
    )
    intent_binding = material.intent_binding if material is not None else result.intent_binding
    execution_binding = (
        material.execution_binding if material is not None else result.execution_binding
    )
    execution_binding_digest = (
        material.execution_binding_digest
        if material is not None
        else result.execution_binding_digest
    )
    intent_adjudication = (
        material.intent_adjudication if material is not None else result.intent_adjudication
    )
    intent_adjudication_digest = (
        material.intent_adjudication_digest
        if material is not None
        else result.intent_adjudication_digest
    )
    return ChatResponse(
        request_id=request_id,
        path=result.route,
        input_risk=result.risk_level,
        model=model_name,
        response=result.response,
        redaction_applied=result.redaction_applied,
        redaction_count=result.redaction_count,
        redacted_types=list(result.redacted_types),
        output_filtered=result.output_filtered,
        output_risk=result.output_risk,
        output_action=result.output_action,
        confirmation_bound=result.confirmation_bound,
        confirmation_display_bound=result.confirmation_display_bound,
        attestation_state=surface.attestation_state if surface is not None else None,
        measurement=surface.measurement if surface is not None else None,
        evidence_type=surface.evidence_type if surface is not None else None,
        approval_generation=(
            surface.approval_generation if surface is not None else result.approval_generation
        ),
        runtime_binding_hash=surface.runtime_binding_hash if surface is not None else None,
        protected_compute_witness=_serialize_dataclass(protected_compute_witness),
        decision_binding=_serialize_dataclass(decision_binding),
        decision_binding_digest=decision_binding_digest,
        intent_binding=_serialize_dataclass(intent_binding),
        execution_binding=_serialize_dataclass(execution_binding),
        execution_binding_digest=execution_binding_digest,
        intent_adjudication=_serialize_dataclass(intent_adjudication),
        intent_adjudication_digest=intent_adjudication_digest,
        secure_inference_applied=result.secure_inference_applied,
        secure_inference_label=result.secure_inference_label,
        secure_inference_score=result.secure_inference_score,
        risk_source=result.risk_source,
    )


@router.post("/api/chat")
async def chat(
    req: ChatRequest,
    settings: Settings = Depends(get_settings),  # noqa: B008
) -> ChatResponse:
    """Process a chat request through the runtime policy pipeline.

    Delegates all policy logic to the service pipeline, keeping
    this handler thin: parse request, call service, format response.

    Args:
        req: Validated chat request with prompt and optional model.
        settings: Injected application settings.

    Returns:
        Chat response with request tracking metadata.
    """
    request_id = str(uuid.uuid4())
    model_name = req.model or settings.ollama_model
    action_intent = req.action_intent.to_core() if req.action_intent is not None else None

    if len(req.prompt) > settings.max_prompt_chars:
        raise HTTPException(
            status_code=422,
            detail=f"Prompt exceeds maximum length of {settings.max_prompt_chars} characters",
        )

    try:
        result = await process_chat(
            req.prompt,
            model_name,
            settings,
            request_id,
            action_intent=action_intent,
            session_id=req.session_id,
            capability=req.capability,
            confirmation_token=req.confirmation_token,
        )
    except ConfirmationInputContractError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except LLMServiceError:
        raise HTTPException(status_code=502, detail="LLM service unavailable") from None
    except SecureInferenceUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None

    confirmation_surface = (
        confirmation_surface_from_context(result.confirmation_context)
        if result.confirmation_context is not None
        else None
    )
    if result.confirmation_required and confirmation_surface is not None:
        detail = confirmation_required_detail_from_surface(
            confirmation_surface,
            message=result.response,
        )
        raise HTTPException(status_code=428, detail=detail)
    if result.route == RouteDecision.REJECT:
        raise HTTPException(status_code=403, detail=result.response)
    return _chat_response_from_result(
        request_id=request_id,
        model_name=model_name,
        result=result,
        confirmation_surface=confirmation_surface,
    )
