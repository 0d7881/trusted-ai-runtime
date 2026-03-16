"""Ollama HTTP client wrapper.

Encapsulates all communication with the Ollama LLM backend.
Errors are logged internally; callers receive LLMServiceError
with no internal details exposed.
"""

import logging
from typing import Any

import httpx

from backend.app.core.config import Settings

logger = logging.getLogger(__name__)


class LLMServiceError(Exception):
    """Raised when the LLM backend is unreachable or returns an error."""


class OllamaClient:
    """Async HTTP client for the Ollama API."""

    def __init__(self, settings: Settings) -> None:
        self._base_url = settings.ollama_base_url
        self._default_model = settings.ollama_model

    async def generate(self, prompt: str, model: str | None = None) -> str:
        """Send a prompt to Ollama and return the generated text.

        Args:
            prompt: The user prompt to send.
            model: Model name override. Uses default if None.

        Returns:
            The generated response text.

        Raises:
            LLMServiceError: If the request fails for any reason.
        """
        model_name = model or self._default_model
        payload: dict[str, Any] = {
            "model": model_name,
            "prompt": prompt,
            "stream": False,
        }
        try:
            async with httpx.AsyncClient(timeout=180.0) as client:
                response = await client.post(
                    f"{self._base_url}/api/generate",
                    json=payload,
                )
                response.raise_for_status()
                data = response.json()
        except httpx.HTTPError:
            logger.exception("Ollama request failed")
            raise LLMServiceError("LLM service unavailable") from None

        return str(data.get("response", ""))

    async def list_models(self) -> dict[str, Any]:
        """Fetch available models from Ollama.

        Returns:
            Raw JSON response from Ollama /api/tags endpoint.

        Raises:
            LLMServiceError: If the request fails for any reason.
        """
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.get(f"{self._base_url}/api/tags")
                response.raise_for_status()
                result: dict[str, Any] = response.json()
        except httpx.HTTPError:
            logger.exception("Ollama model list request failed")
            raise LLMServiceError("LLM service unavailable") from None

        return result
