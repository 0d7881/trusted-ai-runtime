"""Attestation helpers for the Secure World runtime client."""

from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any

from backend.app.core.types import AttestationState
from backend.app.policy.engine import AttestationReport, AttestedRuntimeSnapshot
from backend.app.policy.tee_runtime.protocol import (
    CMD_ATTEST,
    MEASUREMENT_LEN,
    NONCE_LEN,
    STATUS_OK,
)
from backend.app.policy.tee_runtime.transport import TASocketClient

if TYPE_CHECKING:
    from backend.app.core.config import Settings

_OPENSSL_BIN = shutil.which("openssl")
_HEX_32_LEN = MEASUREMENT_LEN * 2


def verify_attestation(
    client: TASocketClient,
    settings: Settings,
) -> tuple[str, AttestationReport]:
    """Verify attestation evidence and return measurement plus report."""
    nonce = os.urandom(NONCE_LEN)
    response = client.send_recv(CMD_ATTEST, nonce)
    if len(response) < 2:
        msg = f"Attestation response too short: {len(response)} bytes"
        raise RuntimeError(msg)
    if response[0] != STATUS_OK:
        msg = f"Attestation failed: status={response[0]}"
        raise RuntimeError(msg)

    quote = _parse_quote_payload(response[1:])
    measurement_hex = quote["measurement"]
    public_key_path = Path(settings.ta_attestation_public_key_path)
    if not public_key_path.exists():
        if settings.ta_require_attestation_verification:
            msg = (
                "TEE attestation public key is missing. Run scripts/runtime/setup_ta.sh "
                "to provision secure_storage and verifier material."
            )
            raise RuntimeError(msg)
        return measurement_hex, AttestationReport(
            state=AttestationState.MEASURED,
            measurement=measurement_hex,
            evidence_type=quote["evidence_type"],
            message="Measurement evidence available, verifier key not configured",
            attested_runtime=_quote_runtime_snapshot(quote),
        )

    if not _verify_quote(public_key_path, nonce, quote):
        msg = "TEE attestation signature verification failed"
        if settings.ta_require_attestation_verification:
            raise RuntimeError(msg)
        return measurement_hex, AttestationReport(
            state=AttestationState.FAILED,
            measurement=measurement_hex,
            evidence_type=quote["evidence_type"],
            message=msg,
            attested_runtime=_quote_runtime_snapshot(quote),
        )

    return measurement_hex, AttestationReport(
        state=AttestationState.VERIFIED,
        measurement=measurement_hex,
        evidence_type=quote["evidence_type"],
        message="Measurement verified by local simulator trust anchor",
        attested_runtime=_quote_runtime_snapshot(quote),
    )


def _parse_quote_payload(payload: bytes) -> dict[str, Any]:
    quote = json.loads(payload.decode("utf-8"))
    if not isinstance(quote, dict):
        raise RuntimeError("Attestation quote is not a JSON object")
    measurement_hex = str(quote.get("measurement", ""))
    signature_hex = str(quote.get("signature", ""))
    key_id = str(quote.get("key_id", ""))
    evidence_type = str(quote.get("evidence_type", ""))
    issued_at = int(quote.get("issued_at", 0))
    generation = int(quote.get("secure_inference_generation", 0))
    runtime_binding_hash = str(quote.get("runtime_binding_hash", ""))
    storage_state = str(quote.get("storage_state", ""))
    storage_reason = str(quote.get("storage_reason", ""))
    persisted_generation = int(quote.get("persisted_generation", 0))
    witness_generation = int(quote.get("witness_generation", 0))
    if len(measurement_hex) != _HEX_32_LEN or len(signature_hex) != 128:
        raise RuntimeError("Attestation quote fields are malformed")
    if len(runtime_binding_hash) != _HEX_32_LEN:
        raise RuntimeError("Attestation quote runtime binding hash is malformed")
    if not key_id or not evidence_type or issued_at <= 0:
        raise RuntimeError("Attestation quote metadata is incomplete")
    if not storage_state or not storage_reason:
        raise RuntimeError("Attestation quote runtime storage metadata is incomplete")
    return {
        "measurement": measurement_hex,
        "signature": signature_hex,
        "key_id": key_id,
        "evidence_type": evidence_type,
        "issued_at": issued_at,
        "secure_inference_generation": generation,
        "runtime_binding_hash": runtime_binding_hash,
        "storage_state": storage_state,
        "storage_reason": storage_reason,
        "persisted_generation": persisted_generation,
        "witness_generation": witness_generation,
    }


def _build_quote_body(nonce: bytes, quote: dict[str, Any]) -> bytes:
    measurement = bytes.fromhex(str(quote["measurement"]))
    key_id = str(quote["key_id"]).encode("utf-8")
    evidence_type = str(quote["evidence_type"]).encode("utf-8")
    binding_hash = bytes.fromhex(str(quote["runtime_binding_hash"]))
    storage_state = str(quote["storage_state"]).encode("utf-8")
    storage_reason = str(quote["storage_reason"]).encode("utf-8")
    issued_at = int(quote["issued_at"])
    generation = int(quote["secure_inference_generation"])
    persisted_generation = int(quote["persisted_generation"])
    witness_generation = int(quote["witness_generation"])
    body = (
        measurement
        + struct.pack("<I", generation)
        + binding_hash
        + bytes([len(storage_state)])
        + storage_state
        + bytes([len(storage_reason)])
        + storage_reason
        + struct.pack("<I", persisted_generation)
        + struct.pack("<I", witness_generation)
        + struct.pack("<Q", issued_at)
        + bytes([len(key_id)])
        + key_id
        + bytes([len(evidence_type)])
        + evidence_type
    )
    return nonce + body


def _quote_runtime_snapshot(quote: dict[str, Any]) -> AttestedRuntimeSnapshot:
    return AttestedRuntimeSnapshot(
        generation=int(quote["secure_inference_generation"]) or None,
        binding_hash=str(quote["runtime_binding_hash"]),
        storage_state=str(quote["storage_state"]),
        storage_reason=str(quote["storage_reason"]),
        persisted_generation=int(quote["persisted_generation"]) or None,
        witness_generation=int(quote["witness_generation"]) or None,
    )


def _verify_quote(public_key_path: Path, nonce: bytes, quote: dict[str, Any]) -> bool:
    if _OPENSSL_BIN is None:
        return False

    message = _build_quote_body(nonce, quote)
    signature = bytes.fromhex(str(quote["signature"]))
    with tempfile.TemporaryDirectory(prefix="tagw-quote-") as temp_dir:
        temp_path = Path(temp_dir)
        message_path = temp_path / "message.bin"
        signature_path = temp_path / "signature.bin"
        message_path.write_bytes(message)
        signature_path.write_bytes(signature)
        result = subprocess.run(  # noqa: S603
            [
                _OPENSSL_BIN,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(public_key_path),
                "-rawin",
                "-in",
                str(message_path),
                "-sigfile",
                str(signature_path),
            ],
            check=False,
            capture_output=True,
            text=True,
        )
    return result.returncode == 0
