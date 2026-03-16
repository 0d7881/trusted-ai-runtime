"""Measurement-bound sealed storage client for the Secure World runtime."""

from __future__ import annotations

import struct

from backend.app.policy.tee_runtime.protocol import (
    CMD_SEAL_DATA,
    CMD_UNSEAL_DATA,
    STATUS_OK,
)
from backend.app.policy.tee_runtime.transport import TASocketClient


def seal_data(client: TASocketClient, data: bytes) -> bytes:
    """Seal data bound to the current runtime PCR state.

    Args:
        client: Active TA socket transport.
        data: Plaintext data to seal.

    Returns:
        Sealed blob (includes PCR snapshot and integrity tag).

    Raises:
        RuntimeError: If the seal operation fails.
    """
    payload = struct.pack("<I", len(data)) + data
    response = client.send_recv(CMD_SEAL_DATA, payload)
    if len(response) < 1 or response[0] != STATUS_OK:
        msg = "CMD_SEAL_DATA failed"
        raise RuntimeError(msg)
    return response[1:]


def unseal_data(client: TASocketClient, blob: bytes) -> bytes:
    """Unseal a blob, verifying PCR binding.

    Args:
        client: Active TA socket transport.
        blob: Sealed blob returned by ``seal_data``.

    Returns:
        Recovered plaintext data.

    Raises:
        RuntimeError: If unseal fails (PCR mismatch, tampered blob, etc.).
    """
    response = client.send_recv(CMD_UNSEAL_DATA, blob)
    if len(response) < 1 or response[0] != STATUS_OK:
        msg = "CMD_UNSEAL_DATA failed"
        raise RuntimeError(msg)
    return response[1:]
