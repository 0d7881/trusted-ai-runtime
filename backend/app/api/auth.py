"""Shared auth helpers for protected API endpoints."""

from __future__ import annotations

import hmac

from fastapi import HTTPException

from backend.app.core.config import Settings


def require_confirmation_api_auth(
    settings: Settings,
    auth_header: str | None,
) -> None:
    """Require the shared confirmation API auth token."""
    expected = settings.confirmation_api_auth_token
    if not auth_header or not hmac.compare_digest(auth_header, expected):
        raise HTTPException(status_code=403, detail="confirmation API auth failed")
