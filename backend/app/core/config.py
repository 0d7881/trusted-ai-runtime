"""Centralized configuration via pydantic-settings.

Loads from environment variables and .env file automatically.
"""

import json
from pathlib import Path
from typing import Any, Self

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from backend.app.core.input_limits import validate_confirmation_target_budget
from backend.app.core.types import EndpointTrustLevel

DEFAULT_TA_SOCKET_PATH = "/tmp/tagw_ta.sock"  # noqa: S108


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # Ollama
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "qwen3.5:9b"

    # Input validation
    max_prompt_chars: int = 10000

    # Feature flags
    enable_redaction: bool = True
    debug: bool = False

    # Audit
    audit_log_path: str = "logs/audit.jsonl"

    # Trust & policy engine
    endpoint_trust_level: EndpointTrustLevel = EndpointTrustLevel.PUBLIC_CLOUD
    policy_engine: str = "tee"
    native_lib_path: str = "secure_engine/build/libpolicy_core.so"
    ta_socket_path: str = DEFAULT_TA_SOCKET_PATH
    rules_config_path: str = "secure_engine/rules.json"
    force_redact_private_cloud: bool = False
    require_trusted_confirmation: bool = True
    confirmation_target: str = "llm.generate"
    ta_verifier_dir: str = "secure_engine/verifier"
    ta_attestation_public_key_path: str = ""
    ta_require_attestation_verification: bool = True
    ta_evidence_type: str = "ed25519-local-quote"
    ta_socket_timeout_seconds: float = 5.0
    enable_confirmation_helper_surfaces: bool = False
    confirmation_helper_localhost_only: bool = True
    confirmation_api_auth_token: str = ""
    enable_secure_inference_classifier: bool = True
    secure_inference_encoder_path: str = "artifacts/secure_inference/risk_encoder.json"
    secure_inference_head_source_path: str = "artifacts/secure_inference/risk_head.bin"
    secure_inference_head_storage_path: str = "secure_engine/secure_storage/models/risk_head.bin"
    secure_inference_threshold: float = 0.55

    # CORS
    cors_origins: list[str] = [
        "http://localhost:3000",
        "http://localhost:8000",
    ]

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: Any) -> Any:
        """Parse CORS origins from env string or pass through list.

        Supports JSON array strings (``'["http://a","http://b"]'``) and
        comma-separated strings (``'http://a,http://b'``).

        Args:
            v: Raw value from environment or default.

        Returns:
            A list of origin strings.
        """
        if isinstance(v, str):
            v = v.strip()
            if v.startswith("["):
                return json.loads(v)
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        return v

    @field_validator(
        "ta_socket_path",
        "ta_verifier_dir",
        "ta_attestation_public_key_path",
        mode="before",
    )
    @classmethod
    def normalize_optional_path_string(cls, v: Any) -> Any:
        if isinstance(v, str):
            return v.strip()
        return v

    @field_validator("confirmation_api_auth_token", mode="before")
    @classmethod
    def normalize_confirmation_api_auth_token(cls, v: Any) -> Any:
        if isinstance(v, str):
            return v.strip()
        return v

    @field_validator("confirmation_target")
    @classmethod
    def validate_confirmation_target(cls, value: str) -> str:
        return validate_confirmation_target_budget(
            value,
            field_name="confirmation_target",
        )

    @model_validator(mode="after")
    def derive_ta_attestation_public_key_path(self) -> Self:
        """Default verifier key path to the active verifier directory."""
        if not self.ta_socket_path:
            self.ta_socket_path = DEFAULT_TA_SOCKET_PATH
        if not self.ta_verifier_dir:
            self.ta_verifier_dir = "secure_engine/verifier"
        if not self.ta_attestation_public_key_path:
            self.ta_attestation_public_key_path = str(
                Path(self.ta_verifier_dir) / "attest_public.pem"
            )
        return self


def get_settings() -> Settings:
    """Create and return application settings.

    Returns:
        Settings instance populated from environment.
    """
    return Settings()
