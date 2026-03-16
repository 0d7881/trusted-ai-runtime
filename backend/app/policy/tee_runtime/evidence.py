"""Evidence and lifecycle helpers for the Secure World runtime."""

from __future__ import annotations

import struct

from backend.app.core.execution_binding import ExecutionInputOrigin
from backend.app.policy.engine import ComponentStatus, MeasurementChain, MeasurementEvent
from backend.app.policy.tee_runtime.protocol import (
    CMD_COMPONENT_STATUS,
    CMD_MEASUREMENT_LOG,
    MEASUREMENT_LEN,
    STATUS_OK,
)
from backend.app.policy.tee_runtime.transport import TASocketClient

_STATE_NAMES = {0: "unloaded", 1: "loading", 2: "ready", 3: "error"}
_EXECUTION_INPUT_ORIGINS = {
    0: ExecutionInputOrigin.NONE,
    1: ExecutionInputOrigin.PROMPT,
    2: ExecutionInputOrigin.SHARED_BUFFER,
    3: ExecutionInputOrigin.RAW_VECTOR,
}
_EVENT_NAMES = {
    0x01: "runtime_binary",
    0x02: "policy_rules",
    0x03: "risk_head_load",
    0x04: "risk_head_unload",
    0x05: "buffer_register",
    0x06: "buffer_release",
    0x07: "component_load",
    0x08: "component_unload",
    0x09: "buffer_zeroize",
    0x0A: "seal_op",
    0x0B: "unseal_op",
    0x0C: "artifact_provision",
    0x0D: "artifact_revoke",
    0x0E: "buffer_bind",
    0x0F: "buffer_consume",
    0x10: "risk_encoder_load",
    0x11: "runtime_state_sync",
    0x12: "runtime_state_restore",
    0x13: "runtime_state_degraded",
}


def get_measurement_log(client: TASocketClient) -> MeasurementChain:
    """Read the PCR-extend measurement chain from the runtime."""
    response = client.send_recv(CMD_MEASUREMENT_LOG, b"")
    if len(response) < 1 + MEASUREMENT_LEN + 4 or response[0] != STATUS_OK:
        msg = "CMD_MEASUREMENT_LOG failed"
        raise RuntimeError(msg)

    pcr = response[1 : 1 + MEASUREMENT_LEN].hex()
    event_count = struct.unpack("<I", response[1 + MEASUREMENT_LEN : 1 + MEASUREMENT_LEN + 4])[0]

    events: list[MeasurementEvent] = []
    pos = 1 + MEASUREMENT_LEN + 4
    for _ in range(event_count):
        if pos + 4 + 1 + MEASUREMENT_LEN + 4 + 4 + 4 + 1 + 1 > len(response):
            break
        index = struct.unpack("<I", response[pos : pos + 4])[0]
        pos += 4
        event_type = response[pos]
        pos += 1
        digest = response[pos : pos + MEASUREMENT_LEN].hex()
        pos += MEASUREMENT_LEN
        runtime_generation = struct.unpack("<I", response[pos : pos + 4])[0]
        pos += 4
        component_load_epoch = struct.unpack("<I", response[pos : pos + 4])[0]
        pos += 4
        buffer_epoch = struct.unpack("<I", response[pos : pos + 4])[0]
        pos += 4
        execution_input_origin = _EXECUTION_INPUT_ORIGINS.get(
            response[pos],
            ExecutionInputOrigin.NONE,
        )
        pos += 1
        label_len = response[pos]
        pos += 1
        if pos + label_len > len(response):
            break
        label = (
            response[pos : pos + label_len].decode("utf-8", errors="replace") if label_len else ""
        )
        pos += label_len
        events.append(
            MeasurementEvent(
                index=index,
                event_type=event_type,
                event_name=_EVENT_NAMES.get(event_type, "unknown"),
                digest=digest,
                label=label,
                runtime_generation=runtime_generation,
                component_load_epoch=component_load_epoch or None,
                buffer_epoch=buffer_epoch or None,
                execution_input_origin=execution_input_origin,
            )
        )

    return MeasurementChain(pcr=pcr, events=tuple(events))


def get_component_status(client: TASocketClient) -> tuple[ComponentStatus, ...]:
    """Read protected component lifecycle state from the runtime."""
    response = client.send_recv(CMD_COMPONENT_STATUS, b"")
    if len(response) < 2 or response[0] != STATUS_OK:
        return ()

    count = response[1]
    components: list[ComponentStatus] = []
    pos = 2
    for _ in range(count):
        if pos + 4 + 1 > len(response):
            break
        component_id = struct.unpack("<I", response[pos : pos + 4])[0]
        pos += 4
        name_len = response[pos]
        pos += 1
        if pos + name_len + 1 + MEASUREMENT_LEN + 4 > len(response):
            break
        name = response[pos : pos + name_len].decode("utf-8", errors="replace")
        pos += name_len
        state_value = response[pos]
        pos += 1
        measurement = response[pos : pos + MEASUREMENT_LEN].hex()
        pos += MEASUREMENT_LEN
        load_epoch = struct.unpack("<I", response[pos : pos + 4])[0]
        pos += 4
        components.append(
            ComponentStatus(
                id=component_id,
                name=name,
                state=_STATE_NAMES.get(state_value, "unknown"),
                measurement=measurement,
                load_epoch=load_epoch,
            )
        )

    return tuple(components)
