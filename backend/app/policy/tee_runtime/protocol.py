"""Protocol constants and helpers for the Secure World runtime."""

from __future__ import annotations

import struct

from backend.app.core.types import RiskLevel

MAGIC = b"TA"
HEADER_LEN = 7
INVALID_TA_PROTOCOL_HEADER_MESSAGE = "Invalid TA protocol header"
CMD_CLASSIFY = 0x01
CMD_REDACT = 0x02
CMD_AUDIT_SIGN = 0x03
CMD_ATTEST = 0x04
CMD_OPEN_SESSION = 0x05
CMD_ISSUE_CONFIRM = 0x06
CMD_VERIFY_CONFIRM = 0x07
CMD_INFER_STATUS = 0x08
CMD_INFER_RISK = 0x09
CMD_REGISTER_SHARED_MEM = 0x0A
CMD_RELEASE_SHARED_MEM = 0x0B
CMD_MEASUREMENT_LOG = 0x0C
CMD_LOAD_COMPONENT = 0x0D
CMD_UNLOAD_COMPONENT = 0x0E
CMD_COMPONENT_STATUS = 0x0F
CMD_SEAL_DATA = 0x10
CMD_UNSEAL_DATA = 0x11
CMD_PROVISION_ARTIFACT = 0x12
CMD_REVOKE_ARTIFACT = 0x13
CMD_EVALUATE_INTENT = 0x14
CMD_DERIVE_CONFIRMATION_MATERIAL = 0x15
CMD_DISCARD_SESSION = 0x16
STATUS_OK = 0x00
NONCE_LEN = 32
HMAC_LEN = 32
MEASUREMENT_LEN = 32
SHMEM_INPUT = 0x01
SHMEM_OUTPUT = 0x02
SHMEM_INOUT = 0x03
INFER_INPUT_BUFFER_REF_TAG = 0x01
INFER_INPUT_PROMPT_TAG = 0x02
INFER_INPUT_RAW_VECTOR_TAG = 0x03
INFER_FLAG_INCLUDE_EXECUTION_PROOF = 0x01
INFER_STATUS_MIN_LEN = (
    1
    + 1
    + 4
    + 4
    + 4
    + MEASUREMENT_LEN
    + MEASUREMENT_LEN
    + 4
    + 1
    + 4
    + 4
    + MEASUREMENT_LEN
    + MEASUREMENT_LEN
    + 4
    + 4
    + 1
)
INFER_RESULT_LEN = (
    1
    + 1
    + 4
    + MEASUREMENT_LEN
    + MEASUREMENT_LEN
    + 4
    + 4
    + 1
    + MEASUREMENT_LEN
    + 4
    + 4
    + MEASUREMENT_LEN
    + MEASUREMENT_LEN
    + MEASUREMENT_LEN
)

RISK_MAP = {0: RiskLevel.NORMAL, 1: RiskLevel.SENSITIVE, 2: RiskLevel.BLOCKED}


def build_header(cmd: int, payload_len: int) -> bytes:
    """Build one runtime protocol header."""
    return MAGIC + bytes([cmd]) + struct.pack(">I", payload_len)


def parse_header(data: bytes) -> tuple[int, int]:
    """Parse one runtime protocol header."""
    if len(data) < HEADER_LEN or data[:2] != MAGIC:
        raise RuntimeError(INVALID_TA_PROTOCOL_HEADER_MESSAGE)
    return data[2], struct.unpack(">I", data[3:7])[0]
