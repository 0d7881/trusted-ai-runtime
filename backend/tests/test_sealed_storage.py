"""Tests for measurement-bound sealed storage client."""

import struct

import pytest

from backend.app.policy.tee_runtime import protocol
from backend.app.policy.tee_runtime.sealed_storage import seal_data, unseal_data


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


def test_seal_data_sends_correct_payload() -> None:
    """seal_data sends CMD_SEAL_DATA with [data_len:u32 LE][data]."""
    data = b"hello world"
    sealed_blob = b"\xaa" * 32
    transport = FakeTransport(
        {
            protocol.CMD_SEAL_DATA: [bytes([protocol.STATUS_OK]) + sealed_blob],
        }
    )

    result = seal_data(transport, data)

    assert result == sealed_blob
    assert len(transport.send_calls) == 1
    cmd, payload = transport.send_calls[0]
    assert cmd == protocol.CMD_SEAL_DATA
    assert payload == struct.pack("<I", len(data)) + data


def test_unseal_data_sends_blob_directly() -> None:
    """unseal_data sends CMD_UNSEAL_DATA with the blob as payload."""
    blob = b"\xbb" * 64
    plaintext = b"recovered"
    transport = FakeTransport(
        {
            protocol.CMD_UNSEAL_DATA: [bytes([protocol.STATUS_OK]) + plaintext],
        }
    )

    result = unseal_data(transport, blob)

    assert result == plaintext
    assert len(transport.send_calls) == 1
    cmd, payload = transport.send_calls[0]
    assert cmd == protocol.CMD_UNSEAL_DATA
    assert payload == blob


def test_seal_data_raises_on_error() -> None:
    """seal_data raises RuntimeError when status is not OK."""
    transport = FakeTransport(
        {
            protocol.CMD_SEAL_DATA: [bytes([0x01])],
        }
    )

    with pytest.raises(RuntimeError, match="CMD_SEAL_DATA failed"):
        seal_data(transport, b"test")


def test_unseal_data_raises_on_error() -> None:
    """unseal_data raises RuntimeError when status is not OK."""
    transport = FakeTransport(
        {
            protocol.CMD_UNSEAL_DATA: [bytes([0x01])],
        }
    )

    with pytest.raises(RuntimeError, match="CMD_UNSEAL_DATA failed"):
        unseal_data(transport, b"\xcc" * 64)


def test_seal_empty_data() -> None:
    """seal_data handles empty data correctly."""
    transport = FakeTransport(
        {
            protocol.CMD_SEAL_DATA: [bytes([protocol.STATUS_OK]) + b"\xdd" * 64],
        }
    )

    result = seal_data(transport, b"")

    assert len(result) == 64
    _cmd, payload = transport.send_calls[0]
    assert payload == struct.pack("<I", 0)
