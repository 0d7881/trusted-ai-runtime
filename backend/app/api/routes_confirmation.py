"""Trusted confirmation endpoints."""

from dataclasses import asdict

from fastapi import APIRouter, Depends, Header, HTTPException, Request

from backend.app.api.auth import require_confirmation_helper_access
from backend.app.api.schemas import (
    ConfirmationApproveRequest,
    ConfirmationApproveResponse,
    ConfirmationChallengeRequest,
    ConfirmationChallengeResponse,
)
from backend.app.core.config import Settings, get_settings
from backend.app.service.confirmation import (
    SecureInferenceUnavailableError,
    approve_confirmation,
    create_confirmation_challenge,
)
from backend.app.service.confirmation_material_helpers import ConfirmationInputContractError

router = APIRouter()


@router.post("/api/confirmation/challenge")
async def confirmation_challenge(
    req: ConfirmationChallengeRequest,
    request: Request,
    settings: Settings = Depends(get_settings),  # noqa: B008
    auth_header: str | None = Header(default=None, alias="X-Confirmation-Auth"),
) -> ConfirmationChallengeResponse:
    """Build a Secure World confirmation challenge for a pending action."""
    require_confirmation_helper_access(
        settings,
        auth_header,
        client_host=request.client.host if request.client is not None else None,
    )
    model_name = req.model or settings.ollama_model
    try:
        challenge = create_confirmation_challenge(
            req.prompt,
            model_name,
            settings,
            action_intent=req.action_intent.to_core() if req.action_intent is not None else None,
            target=req.target,
        )
        if isinstance(challenge, ConfirmationChallengeResponse):
            return challenge
        return ConfirmationChallengeResponse(**asdict(challenge))
    except ConfirmationInputContractError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except SecureInferenceUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None


@router.post("/api/confirmation/approve")
async def confirmation_approve(
    req: ConfirmationApproveRequest,
    request: Request,
    settings: Settings = Depends(get_settings),  # noqa: B008
    auth_header: str | None = Header(default=None, alias="X-Confirmation-Auth"),
) -> ConfirmationApproveResponse:
    """Issue a trusted confirmation token for a prepared challenge."""
    require_confirmation_helper_access(
        settings,
        auth_header,
        client_host=request.client.host if request.client is not None else None,
    )
    try:
        approval = approve_confirmation(
            req.session_id,
            req.capability,
            req.action_digest,
            req.action_summary,
            req.display_hash,
            req.approval_generation,
            req.runtime_binding_hash,
            settings,
            intent_binding=req.intent_binding.to_core(),
        )
        if isinstance(approval, ConfirmationApproveResponse):
            return approval
        return ConfirmationApproveResponse(**asdict(approval))
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from None
