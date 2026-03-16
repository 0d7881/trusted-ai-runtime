"""Artifact lifecycle client for the Secure World runtime."""

from __future__ import annotations

import struct

from backend.app.policy.engine import ComponentStatus
from backend.app.policy.tee_runtime.protocol import (
    CMD_PROVISION_ARTIFACT,
    CMD_REVOKE_ARTIFACT,
    MEASUREMENT_LEN,
    STATUS_OK,
)
from backend.app.policy.tee_runtime.transport import TASocketClient

_COMPONENT_STATES = {0: "unloaded", 1: "loading", 2: "ready", 3: "error"}


def provision_artifact(
    client: TASocketClient,
    name: str,
    data: bytes,
) -> ComponentStatus:
    """Provision an artifact into the Secure World runtime.

    Computes a measurement of the artifact data, registers it as a component,
    extends the measurement log, and invalidates all active sessions.

    Args:
        client: Active TA socket transport.
        name: Artifact name (component identifier).
        data: Raw artifact data.

    Returns:
        ComponentStatus with the assigned ID and measurement.

    Raises:
        RuntimeError: If provisioning fails.
    """
    name_bytes = name.encode("utf-8")
    if len(name_bytes) == 0 or len(name_bytes) > 31:
        msg = f"Artifact name too long or empty: {name!r}"
        raise ValueError(msg)

    payload = bytes([len(name_bytes)]) + name_bytes + data
    response = client.send_recv(CMD_PROVISION_ARTIFACT, payload)
    if len(response) < 1 + 4 + MEASUREMENT_LEN or response[0] != STATUS_OK:
        msg = f"CMD_PROVISION_ARTIFACT failed for artifact {name!r}"
        raise RuntimeError(msg)

    component_id = struct.unpack("<I", response[1:5])[0]
    measurement = response[5 : 5 + MEASUREMENT_LEN].hex()
    return ComponentStatus(
        id=component_id,
        name=name,
        state="ready",
        measurement=measurement,
        load_epoch=0,
    )


def revoke_artifact(client: TASocketClient, component_id: int) -> None:
    """Revoke an artifact from the Secure World runtime.

    Unloads the component, extends the measurement log, and invalidates
    all active sessions.

    Args:
        client: Active TA socket transport.
        component_id: ID of the component to revoke.

    Raises:
        RuntimeError: If revocation fails.
    """
    payload = struct.pack("<I", component_id)
    response = client.send_recv(CMD_REVOKE_ARTIFACT, payload)
    if len(response) < 1 or response[0] != STATUS_OK:
        msg = f"CMD_REVOKE_ARTIFACT failed for component {component_id}"
        raise RuntimeError(msg)
