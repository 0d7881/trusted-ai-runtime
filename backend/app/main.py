"""Trusted AI Runtime — FastAPI application entrypoint.

This module is intentionally thin: create app, mount routes, add middleware.
All business logic lives in dedicated modules.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.api.routes_chat import router as chat_router
from backend.app.api.routes_confirmation import router as confirmation_router
from backend.app.api.routes_health import router as health_router
from backend.app.core.config import get_settings


def create_app() -> FastAPI:
    """Build and configure the FastAPI application.

    Returns:
        Configured FastAPI instance with routes and middleware.
    """
    settings = get_settings()

    application = FastAPI(title="Trusted AI Runtime")

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    application.include_router(health_router)
    application.include_router(confirmation_router)
    application.include_router(chat_router)

    return application


app = create_app()
