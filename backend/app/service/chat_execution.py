"""Execution helpers for the chat pipeline."""

from __future__ import annotations

from dataclasses import dataclass

from backend.app.core.config import Settings
from backend.app.core.types import OutputAction, RiskLevel, RouteDecision
from backend.app.llm.ollama_client import OllamaClient
from backend.app.policy.engine import PolicyEngine
from backend.app.policy.output_guard import check_output

_OUTPUT_FILTERED_RESPONSE = "Response filtered: output did not pass safety checks."


@dataclass(frozen=True)
class PreparedPrompt:
    """Prompt payload prepared for outbound model execution."""

    llm_prompt: str
    redaction_applied: bool = False
    redaction_count: int = 0
    redacted_types: tuple[str, ...] = ()


@dataclass(frozen=True)
class GovernedResponse:
    """Model output after runtime governance has been applied."""

    response_text: str
    output_filtered: bool = False
    output_risk: RiskLevel = RiskLevel.NORMAL
    output_action: OutputAction = OutputAction.ALLOW


def prepare_prompt(prompt: str, route: RouteDecision, engine: PolicyEngine) -> PreparedPrompt:
    """Prepare the outbound prompt, applying redaction when required."""
    if route != RouteDecision.REDACT_FORWARD:
        return PreparedPrompt(llm_prompt=prompt)

    redaction = engine.redact(prompt)
    return PreparedPrompt(
        llm_prompt=redaction.redacted_text,
        redaction_applied=True,
        redaction_count=redaction.redaction_count,
        redacted_types=tuple(redaction.redacted_types),
    )


async def generate_model_response(prompt: str, model: str, settings: Settings) -> str:
    """Send the prepared prompt to the configured model endpoint."""
    client = OllamaClient(settings)
    return await client.generate(prompt, model)


def govern_output(
    response_text: str,
    original_prompt: str,
    engine: PolicyEngine,
) -> GovernedResponse:
    """Apply output filtering or redaction before returning a model response."""
    output_check = check_output(response_text, original_prompt=original_prompt)
    if output_check.safe:
        return GovernedResponse(response_text=response_text, output_risk=output_check.risk_level)

    if output_check.risk_level == RiskLevel.BLOCKED:
        return GovernedResponse(
            response_text=_OUTPUT_FILTERED_RESPONSE,
            output_filtered=True,
            output_risk=output_check.risk_level,
            output_action=OutputAction.FILTER,
        )

    redacted_output = engine.redact(response_text)
    return GovernedResponse(
        response_text=redacted_output.redacted_text,
        output_filtered=redacted_output.redaction_count > 0,
        output_risk=output_check.risk_level,
        output_action=OutputAction.REDACT,
    )
