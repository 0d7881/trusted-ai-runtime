"""Tests for the component lifecycle endpoint."""

from unittest.mock import patch

from starlette.testclient import TestClient


def test_component_status_endpoint() -> None:
    """GET /api/components returns component list."""
    from fastapi import FastAPI

    from backend.app.api.routes_health import router

    app = FastAPI()
    app.include_router(router)

    mock_result = {
        "runtime_generation": 7,
        "storage": {
            "state": "ready",
            "reason": "none",
            "persisted_generation": 7,
            "witness_generation": 7,
        },
        "components": [
            {
                "id": 1,
                "name": "risk_head",
                "state": "ready",
                "measurement": "ff" * 32,
                "load_epoch": 1,
            },
        ],
    }

    client = TestClient(app)
    with patch(
        "backend.app.api.routes_health.get_component_status",
        return_value=mock_result,
    ):
        response = client.get("/api/components")

    assert response.status_code == 200
    data = response.json()
    assert data["runtime_generation"] == 7
    assert data["storage"]["state"] == "ready"
    assert len(data["components"]) == 1
    comp = data["components"][0]
    assert comp["name"] == "risk_head"
    assert comp["state"] == "ready"
    assert comp["measurement"] == "ff" * 32
    assert comp["load_epoch"] == 1
    assert "generation" not in comp


def test_component_status_empty() -> None:
    """GET /api/components returns empty list for engines without components."""
    from fastapi import FastAPI

    from backend.app.api.routes_health import router

    app = FastAPI()
    app.include_router(router)

    mock_result: dict[str, object] = {
        "runtime_generation": None,
        "storage": {
            "state": None,
            "reason": None,
            "persisted_generation": None,
            "witness_generation": None,
        },
        "components": [],
    }
    client = TestClient(app)
    with patch(
        "backend.app.api.routes_health.get_component_status",
        return_value=mock_result,
    ):
        response = client.get("/api/components")

    assert response.status_code == 200
    assert response.json()["components"] == []
