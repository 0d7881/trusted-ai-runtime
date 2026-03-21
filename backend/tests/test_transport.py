"""Tests for low-level TA socket transport lifecycle semantics."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from backend.app.policy.tee_runtime import protocol
from backend.app.policy.tee_runtime.transport import (
    TA_CONNECTION_CLOSED_UNEXPECTEDLY_MESSAGE,
    TASocketClient,
)


class _FakeSocket:
    def __init__(
        self,
        *,
        recv_chunks: list[bytes] | None = None,
        send_error: OSError | None = None,
        recv_error_at: int | None = None,
        recv_error: OSError | None = None,
    ) -> None:
        self._recv_chunks = list(recv_chunks or [])
        self._send_error = send_error
        self._recv_error_at = recv_error_at
        self._recv_error = recv_error
        self._recv_calls = 0
        self.closed = False
        self.connected_path: str | None = None
        self.timeout_seconds: float | None = None
        self.sent_payloads: list[bytes] = []

    def settimeout(self, timeout_seconds: float) -> None:
        self.timeout_seconds = timeout_seconds

    def connect(self, socket_path: str) -> None:
        self.connected_path = socket_path

    def sendall(self, payload: bytes) -> None:
        self.sent_payloads.append(payload)
        if self._send_error is not None:
            raise self._send_error

    def recv(self, _size: int) -> bytes:
        self._recv_calls += 1
        if self._recv_error_at == self._recv_calls:
            assert self._recv_error is not None
            raise self._recv_error
        if not self._recv_chunks:
            return b""
        return self._recv_chunks.pop(0)

    def close(self) -> None:
        self.closed = True


def _build_client(monkeypatch: pytest.MonkeyPatch, fake_socket: _FakeSocket) -> TASocketClient:
    monkeypatch.setattr(
        "backend.app.policy.tee_runtime.transport.socket.socket",
        lambda *args, **kwargs: fake_socket,
    )
    monkeypatch.setattr(
        "backend.app.policy.tee_runtime.transport.os.stat",
        lambda _path: SimpleNamespace(st_dev=1, st_ino=2, st_ctime_ns=3),
    )
    return TASocketClient("test-transport.sock", timeout_seconds=2.0)


def test_transport_marks_connection_unusable_after_sendall_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_socket = _FakeSocket(send_error=OSError("broken pipe"))
    client = _build_client(monkeypatch, fake_socket)

    with pytest.raises(OSError, match="broken pipe"):
        client.send_recv(protocol.CMD_CLASSIFY, b"payload")

    assert client.is_usable() is False
    assert fake_socket.closed is True


def test_transport_marks_connection_unusable_after_recv_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_socket = _FakeSocket(
        recv_error_at=1,
        recv_error=OSError("connection reset"),
    )
    client = _build_client(monkeypatch, fake_socket)

    with pytest.raises(OSError, match="connection reset"):
        client.send_recv(protocol.CMD_CLASSIFY, b"payload")

    assert client.is_usable() is False
    assert fake_socket.closed is True


def test_transport_marks_connection_unusable_after_unexpected_eof(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_socket = _FakeSocket()
    client = _build_client(monkeypatch, fake_socket)

    with pytest.raises(RuntimeError, match=TA_CONNECTION_CLOSED_UNEXPECTEDLY_MESSAGE):
        client.send_recv(protocol.CMD_CLASSIFY, b"payload")

    assert client.is_usable() is False
    assert fake_socket.closed is True


def test_transport_marks_connection_unusable_after_invalid_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_socket = _FakeSocket(recv_chunks=[b"invalid"])
    client = _build_client(monkeypatch, fake_socket)

    with pytest.raises(RuntimeError, match=protocol.INVALID_TA_PROTOCOL_HEADER_MESSAGE):
        client.send_recv(protocol.CMD_CLASSIFY, b"payload")

    assert client.is_usable() is False
    assert fake_socket.closed is True
