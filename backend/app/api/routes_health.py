"""Health, diagnostic, and attestation endpoints."""

from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException

from backend.app.api.auth import require_confirmation_api_auth
from backend.app.api.schemas import (
    AttestationStatusResponse,
    ComponentStatusResponse,
    HealthResponse,
    MeasurementLogResponse,
    ValidationRuntimeStatusResponse,
)
from backend.app.core.config import Settings, get_settings
from backend.app.llm.ollama_client import LLMServiceError, OllamaClient

router = APIRouter()


@router.get("/health")
async def health() -> HealthResponse:
    """Return runtime API health status."""
    return HealthResponse()


@router.get("/api/validation/runtime")
async def validation_runtime_status(
    settings: Settings = Depends(get_settings),  # noqa: B008
    auth_header: str | None = Header(default=None, alias="X-Confirmation-Auth"),
) -> ValidationRuntimeStatusResponse:
    """Return the canonical validation-runtime readiness profile."""
    require_confirmation_api_auth(settings, auth_header)
    from backend.app.service.pipeline import get_validation_runtime_status

    return ValidationRuntimeStatusResponse.model_validate(get_validation_runtime_status(settings))


@router.get("/api/models")
async def list_models(
    settings: Settings = Depends(get_settings),  # noqa: B008
) -> dict[str, Any]:
    """Proxy Ollama model listing.

    Args:
        settings: Injected application settings.

    Returns:
        Raw model list from Ollama.
    """
    client = OllamaClient(settings)
    try:
        return await client.list_models()
    except LLMServiceError:
        raise HTTPException(status_code=502, detail="LLM service unavailable") from None


@router.get("/api/attestation")
async def attestation(
    settings: Settings = Depends(get_settings),  # noqa: B008
) -> AttestationStatusResponse:
    """Return TA attestation verification result.

    Only available when POLICY_ENGINE=tee. Shows TA self-measurement
    hash for verifying Trusted Application integrity.

    Args:
        settings: Injected application settings.

    Returns:
        Attestation status and TA measurement hash.
    """
    from backend.app.service.pipeline import get_attestation_status

    return AttestationStatusResponse.model_validate(get_attestation_status(settings))


@router.get("/api/measurement-log")
async def measurement_log(
    settings: Settings = Depends(get_settings),  # noqa: B008
) -> MeasurementLogResponse:
    """Return the PCR-extend measurement chain from the Secure World.

    Only available when POLICY_ENGINE=tee.

    Args:
        settings: Injected application settings.

    Returns:
        PCR value and ordered event log.
    """
    from backend.app.service.pipeline import get_measurement_log_status

    try:
        return MeasurementLogResponse.model_validate(get_measurement_log_status(settings))
    except RuntimeError as exc:
        raise HTTPException(status_code=501, detail=str(exc)) from None


@router.get("/api/components")
async def component_status(
    settings: Settings = Depends(get_settings),  # noqa: B008
) -> ComponentStatusResponse:
    """Return lifecycle status of protected compute components.

    Only available when POLICY_ENGINE=tee.

    Args:
        settings: Injected application settings.

    Returns:
        List of component status entries.
    """
    from backend.app.service.pipeline import get_component_status

    return ComponentStatusResponse.model_validate(get_component_status(settings))
