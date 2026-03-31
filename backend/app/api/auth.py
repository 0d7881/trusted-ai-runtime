"""Shared auth helpers for protected API endpoints."""

from __future__ import annotations

import hmac
from ipaddress import ip_address

from fastapi import HTTPException

from backend.app.core.config import Settings


def require_confirmation_api_auth(
    settings: Settings,
    auth_header: str | None,
) -> None:
    """Require the shared confirmation API auth token."""
    expected = settings.confirmation_api_auth_token
    if not expected:
        raise HTTPException(status_code=503, detail="confirmation API auth not configured")
    if not auth_header or not hmac.compare_digest(auth_header, expected):
        raise HTTPException(status_code=403, detail="confirmation API auth failed")


def require_confirmation_helper_access(
    settings: Settings,
    auth_header: str | None,
    *,
    client_host: str | None,
) -> None:
    """Require that helper surfaces are enabled, loopback-bound, and authenticated."""

    if not settings.enable_confirmation_helper_surfaces:
        raise HTTPException(status_code=503, detail="confirmation helper surfaces are disabled")
    if settings.confirmation_helper_localhost_only and not _is_loopback_host(client_host):
        raise HTTPException(
            status_code=403,
            detail="confirmation helper endpoints only accept loopback requests",
        )
    require_confirmation_api_auth(settings, auth_header)


def _is_loopback_host(client_host: str | None) -> bool:
    if client_host is None:
        return False
    if client_host == "localhost":
        return True
    try:
        return ip_address(client_host).is_loopback
    except ValueError:
        return False
