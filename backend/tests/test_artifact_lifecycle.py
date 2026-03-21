"""Tests for artifact lifecycle client."""

import struct

import pytest

from backend.app.policy.tee_runtime import protocol
from backend.app.policy.tee_runtime.artifact import provision_artifact, revoke_artifact


class FakeTransport:
    """Minimal test transport that records calls and returns canned responses."""

    def __init__(self, responses: dict[int, list[bytes]]) -> None:
        self._responses = responses
        self.send_calls: list[tuple[int, bytes]] = []

    def send_recv(self, cmd: int, payload: bytes) -> bytes:
        self.send_calls.append((cmd, payload))
        queue = self._responses.get(cmd, [])
        if not queue:
            return bytes([protocol.STATUS_OK])
        return queue.pop(0)


def _build_provision_response(component_id: int, measurement: bytes) -> bytes:
    return bytes([protocol.STATUS_OK]) + struct.pack("<I", component_id) + measurement


def test_provision_artifact_sends_correct_payload() -> None:
    """provision_artifact sends CMD_PROVISION_ARTIFACT with [name_len][name][data]."""
    measurement = bytes.fromhex("aa" * 32)
    transport = FakeTransport(
        {
            protocol.CMD_PROVISION_ARTIFACT: [_build_provision_response(1, measurement)],
        }
    )

    result = provision_artifact(transport, "risk_head", b"\x01\x02\x03")

    assert result.id == 1
    assert result.name == "risk_head"
    assert result.state == "ready"
    assert result.measurement == "aa" * 32

    cmd, payload = transport.send_calls[0]
    assert cmd == protocol.CMD_PROVISION_ARTIFACT
    name_bytes = b"risk_head"
    assert payload == bytes([len(name_bytes)]) + name_bytes + b"\x01\x02\x03"


def test_revoke_artifact_sends_component_id() -> None:
    """revoke_artifact sends CMD_REVOKE_ARTIFACT with [component_id:u32 LE]."""
    transport = FakeTransport(
        {
            protocol.CMD_REVOKE_ARTIFACT: [bytes([protocol.STATUS_OK])],
        }
    )

    revoke_artifact(transport, 42)

    cmd, payload = transport.send_calls[0]
    assert cmd == protocol.CMD_REVOKE_ARTIFACT
    assert payload == struct.pack("<I", 42)


def test_provision_artifact_raises_on_error() -> None:
    """provision_artifact raises RuntimeError on failure."""
    transport = FakeTransport(
        {
            protocol.CMD_PROVISION_ARTIFACT: [bytes([0x01])],
        }
    )

    with pytest.raises(RuntimeError, match="CMD_PROVISION_ARTIFACT failed"):
        provision_artifact(transport, "test_comp", b"data")


def test_revoke_artifact_raises_on_error() -> None:
    """revoke_artifact raises RuntimeError on failure."""
    transport = FakeTransport(
        {
            protocol.CMD_REVOKE_ARTIFACT: [bytes([0x01])],
        }
    )

    with pytest.raises(RuntimeError, match="CMD_REVOKE_ARTIFACT failed"):
        revoke_artifact(transport, 1)


def test_provision_artifact_name_too_long() -> None:
    """provision_artifact rejects names over 31 bytes."""
    transport = FakeTransport({})

    with pytest.raises(ValueError, match="too long"):
        provision_artifact(transport, "a" * 32, b"data")


def test_provision_artifact_empty_name() -> None:
    """provision_artifact rejects empty names."""
    transport = FakeTransport({})

    with pytest.raises(ValueError, match="too long or empty"):
        provision_artifact(transport, "", b"data")
