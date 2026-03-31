"""Tests for the measurement log endpoint."""

from unittest.mock import patch

from starlette.testclient import TestClient

from backend.app.core.execution_binding import ExecutionInputOrigin
from backend.app.policy.engine import (
    MeasurementChain,
    MeasurementEvent,
)


def test_measurement_log_endpoint() -> None:
    """GET /api/measurement-log returns PCR and events."""
    from fastapi import FastAPI

    from backend.app.api.routes_health import router

    app = FastAPI()
    app.include_router(router)

    mock_chain = MeasurementChain(
        pcr="bb" * 32,
        events=(
            MeasurementEvent(
                index=0,
                event_type=1,
                event_name="runtime_binary",
                digest="cc" * 32,
                label="runtime",
                runtime_generation=0,
                execution_input_origin=ExecutionInputOrigin.NONE,
            ),
            MeasurementEvent(
                index=1,
                event_type=2,
                event_name="policy_rules",
                digest="dd" * 32,
                label="rules",
                runtime_generation=0,
                execution_input_origin=ExecutionInputOrigin.NONE,
            ),
            MeasurementEvent(
                index=2,
                event_type=14,
                event_name="buffer_bind",
                digest="ee" * 32,
                label="bind_buf_2",
                runtime_generation=7,
                buffer_epoch=2,
                execution_input_origin=ExecutionInputOrigin.SHARED_BUFFER,
            ),
            MeasurementEvent(
                index=3,
                event_type=16,
                event_name="risk_encoder_load",
                digest="ff" * 32,
                label="risk_encoder",
                runtime_generation=7,
                execution_input_origin=ExecutionInputOrigin.NONE,
            ),
            MeasurementEvent(
                index=4,
                event_type=19,
                event_name="runtime_state_degraded",
                digest="aa" * 32,
                label="runtime_degraded",
                runtime_generation=7,
                execution_input_origin=ExecutionInputOrigin.NONE,
            ),
        ),
    )

    mock_result = {
        "pcr": mock_chain.pcr,
        "events": [
            {
                "index": e.index,
                "event_type": e.event_type,
                "event_name": e.event_name,
                "digest": e.digest,
                "label": e.label,
                "runtime_generation": e.runtime_generation,
                "component_load_epoch": e.component_load_epoch,
                "buffer_epoch": e.buffer_epoch,
                "execution_input_origin": e.execution_input_origin,
            }
            for e in mock_chain.events
        ],
    }

    client = TestClient(app)
    with patch(
        "backend.app.api.routes_health.get_measurement_log_status",
        return_value=mock_result,
    ):
        response = client.get("/api/measurement-log")

    assert response.status_code == 200
    data = response.json()
    assert data["pcr"] == "bb" * 32
    assert len(data["events"]) == 5
    assert data["events"][0]["label"] == "runtime"
    assert data["events"][1]["event_type"] == 2
    assert data["events"][2]["event_name"] == "buffer_bind"
    assert data["events"][2]["buffer_epoch"] == 2
    assert data["events"][2]["execution_input_origin"] == "shared_buffer"
    assert data["events"][3]["event_name"] == "risk_encoder_load"
    assert data["events"][3]["execution_input_origin"] == "none"
    assert data["events"][4]["event_name"] == "runtime_state_degraded"
    assert data["events"][4]["execution_input_origin"] == "none"


def test_measurement_log_unavailable() -> None:
    """GET /api/measurement-log returns 501 when unavailable."""
    from fastapi import FastAPI

    from backend.app.api.routes_health import router

    app = FastAPI()
    app.include_router(router)

    client = TestClient(app)
    with patch(
        "backend.app.api.routes_health.get_measurement_log_status",
        side_effect=RuntimeError("Measurement log only available with tee engine"),
    ):
        response = client.get("/api/measurement-log")

    assert response.status_code == 501
