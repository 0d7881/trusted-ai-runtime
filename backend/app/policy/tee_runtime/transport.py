"""Socket transport for the Secure World runtime."""

from __future__ import annotations

import json
import os
import socket
import time
from typing import ClassVar

from backend.app.policy.tee_runtime.protocol import (
    HEADER_LEN,
    STATUS_OK,
    build_header,
    parse_header,
)

SecureInferenceProbeFingerprint = tuple[
    int | None,
    str | None,
    str | None,
    int | None,
    int | None,
    str | None,
    str | None,
    int | None,
    int | None,
]
SocketInstanceIdentity = tuple[int, int, int]
SecureInferenceProbeCacheKey = tuple[str, SocketInstanceIdentity, SecureInferenceProbeFingerprint]
TA_CONNECTION_CLOSED_UNEXPECTEDLY_MESSAGE = "TA connection closed unexpectedly"


class TASocketClient:
    """Small socket transport used by the Secure World runtime client."""

    _stable_secure_inference_probe_cache: ClassVar[dict[SecureInferenceProbeCacheKey, str]] = {}
    _validation_recoverable_secure_inference_probe_cache: ClassVar[
        dict[SecureInferenceProbeCacheKey, tuple[float, str]]
    ] = {}

    def __init__(self, socket_path: str, timeout_seconds: float = 5.0) -> None:
        """Connect to the runtime Unix socket."""
        self._socket_path = socket_path
        self._timeout_seconds = timeout_seconds
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.settimeout(timeout_seconds)
        self._sock.connect(socket_path)
        self._socket_instance_identity = self._load_socket_instance_identity(socket_path)
        self._closed = False

    def send_recv(self, cmd: int, payload: bytes) -> bytes:
        """Send one command and return the raw response payload."""
        try:
            self._sock.sendall(build_header(cmd, len(payload)) + payload)
            response_header = self._recv_exact(HEADER_LEN)
            _, response_len = parse_header(response_header)
            if response_len == 0:
                return b""
            return self._recv_exact(response_len)
        except (OSError, RuntimeError):
            self.close()
            raise

    def request_json(self, cmd: int, payload: dict[str, object]) -> dict[str, object]:
        """Send one JSON command and decode the JSON body."""
        response = self.send_recv(cmd, json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        if len(response) < 1 or response[0] != STATUS_OK:
            msg = f"TA command 0x{cmd:02x} failed"
            raise RuntimeError(msg)
        if len(response) == 1:
            return {}
        decoded = json.loads(response[1:].decode("utf-8"))
        if not isinstance(decoded, dict):
            msg = "TA JSON response is not an object"
            raise RuntimeError(msg)
        return decoded

    def close(self) -> None:
        """Close the underlying socket."""
        if self._closed:
            return
        self._closed = True
        self._sock.close()

    def is_usable(self) -> bool:
        """Return whether the current socket can still be reused."""
        return not self._closed

    def _secure_inference_probe_cache_key(
        self,
        fingerprint: SecureInferenceProbeFingerprint,
    ) -> SecureInferenceProbeCacheKey | None:
        if self._socket_instance_identity is None:
            return None
        return (self._socket_path, self._socket_instance_identity, fingerprint)

    @staticmethod
    def _load_socket_instance_identity(
        socket_path: str,
    ) -> SocketInstanceIdentity | None:
        try:
            stat_result = os.stat(socket_path)
        except OSError:
            return None
        return (stat_result.st_dev, stat_result.st_ino, stat_result.st_ctime_ns)

    def get_stable_secure_inference_probe_cache(
        self,
        fingerprint: SecureInferenceProbeFingerprint,
    ) -> str | None:
        """Return one stable terminal prompt-path blocker for this runtime fingerprint."""
        key = self._secure_inference_probe_cache_key(fingerprint)
        if key is None:
            return None
        return self._stable_secure_inference_probe_cache.get(key)

    def set_stable_secure_inference_probe_cache(
        self,
        fingerprint: SecureInferenceProbeFingerprint,
        blocker: str,
    ) -> None:
        """Persist one cross-request terminal prompt-path blocker."""
        key = self._secure_inference_probe_cache_key(fingerprint)
        if key is None:
            return
        self._stable_secure_inference_probe_cache[key] = blocker
        self._validation_recoverable_secure_inference_probe_cache.pop(key, None)

    def get_validation_recoverable_secure_inference_probe_cache(
        self,
        fingerprint: SecureInferenceProbeFingerprint,
    ) -> str | None:
        """Return one short-lived recoverable validation probe blocker for this runtime."""
        key = self._secure_inference_probe_cache_key(fingerprint)
        if key is None:
            return None
        cached = self._validation_recoverable_secure_inference_probe_cache.get(key)
        if cached is None:
            return None
        expires_at, blocker = cached
        if expires_at <= time.monotonic():
            self._validation_recoverable_secure_inference_probe_cache.pop(key, None)
            return None
        return blocker

    def set_validation_recoverable_secure_inference_probe_cache(
        self,
        fingerprint: SecureInferenceProbeFingerprint,
        blocker: str,
    ) -> None:
        """Remember one recoverable validation probe blocker long enough to throttle retries."""
        ttl_seconds = min(self._timeout_seconds, 1.0)
        key = self._secure_inference_probe_cache_key(fingerprint)
        if key is None:
            return
        self._validation_recoverable_secure_inference_probe_cache[key] = (
            time.monotonic() + ttl_seconds,
            blocker,
        )

    def clear_validation_recoverable_secure_inference_probe_cache(
        self,
        fingerprint: SecureInferenceProbeFingerprint,
    ) -> None:
        """Drop any short-lived recoverable validation blocker for this runtime."""
        key = self._secure_inference_probe_cache_key(fingerprint)
        if key is None:
            return
        self._validation_recoverable_secure_inference_probe_cache.pop(key, None)

    def _recv_exact(self, size: int) -> bytes:
        data = b""
        while len(data) < size:
            chunk = self._sock.recv(size - len(data))
            if not chunk:
                raise RuntimeError(TA_CONNECTION_CLOSED_UNEXPECTEDLY_MESSAGE)
            data += chunk
        return data
