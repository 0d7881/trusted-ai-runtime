"""Native C policy engine via ctypes.

Loads ``libpolicy_core.so`` and calls C functions for classification,
redaction, and route decision. Structure layouts mirror ``types.h``
exactly — any mismatch will produce undefined behaviour.
"""

from __future__ import annotations

import ctypes
import os
from contextlib import suppress
from ctypes import POINTER, c_char, c_char_p, c_int, c_int32
from typing import TYPE_CHECKING

from backend.app.core.types import EndpointTrustLevel, RiskLevel, RouteDecision
from backend.app.policy.classifier import ClassificationResult
from backend.app.policy.engine import PolicyEngine
from backend.app.policy.redactor import RedactionResult

if TYPE_CHECKING:
    pass

# --- Buffer limits (must match types.h) ---
MAX_REASONS = 16
MAX_REASON_LEN = 128
MAX_PATTERNS = 16
MAX_PATTERN_LEN = 256
MAX_REDACTED_TEXT = 16384
MAX_REDACTED_TYPES = 8
MAX_TYPE_LEN = 32

# --- Risk / Trust / Route constants (must match types.h) ---
_RISK_MAP = {0: RiskLevel.NORMAL, 1: RiskLevel.SENSITIVE, 2: RiskLevel.BLOCKED}
_TRUST_MAP = {
    EndpointTrustLevel.LOCAL: 0,
    EndpointTrustLevel.PRIVATE_CLOUD: 1,
    EndpointTrustLevel.PUBLIC_CLOUD: 2,
}
_ROUTE_MAP = {
    0: RouteDecision.FORWARD,
    1: RouteDecision.REDACT_FORWARD,
    2: RouteDecision.REJECT,
}


# --- ctypes Structure definitions (mirrors types.h) ---


class CClassifyResult(ctypes.Structure):
    """Mirrors C ``ClassifyResult`` from types.h."""

    _fields_ = [
        ("risk_level", c_int32),
        ("reason_count", c_int32),
        ("reasons", (c_char * MAX_REASON_LEN) * MAX_REASONS),
        ("pattern_count", c_int32),
        ("patterns", (c_char * MAX_PATTERN_LEN) * MAX_PATTERNS),
    ]


class CRedactResult(ctypes.Structure):
    """Mirrors C ``RedactResult`` from types.h."""

    _fields_ = [
        ("redacted_text", c_char * MAX_REDACTED_TEXT),
        ("redaction_count", c_int32),
        ("type_count", c_int32),
        ("redacted_types", (c_char * MAX_TYPE_LEN) * MAX_REDACTED_TYPES),
    ]


class NativeEngine(PolicyEngine):
    """C policy engine loaded via ctypes.

    Wraps ``libpolicy_core.so`` with the unified PolicyEngine interface.
    The shared library must expose: ``policy_init``, ``classify_input``,
    ``decide_route``, ``redact_init``, ``redact_text``, ``policy_cleanup``,
    ``redact_cleanup``.

    Args:
        lib_path: Path to ``libpolicy_core.so``.
        config_path: Path to ``rules.json``, or empty for built-in defaults.
    """

    def __init__(self, lib_path: str, config_path: str) -> None:
        self._lib: ctypes.CDLL | None = None
        self._closed = False
        self._policy_initialized = False
        self._redact_initialized = False
        abs_lib = os.path.abspath(lib_path)
        self._lib = ctypes.CDLL(abs_lib)
        self._setup_signatures()

        # Initialize with config (NULL for built-in defaults)
        cfg = config_path.encode("utf-8") if config_path else None
        rc = self._lib.policy_init(cfg)
        if rc != 0:
            msg = f"policy_init failed (rc={rc}) for config: {config_path!r}"
            raise RuntimeError(msg)
        self._policy_initialized = True

        # redact_init shares the same global config, safe to call twice
        rc = self._lib.redact_init(cfg)
        if rc != 0:
            self.close()
            msg = f"redact_init failed (rc={rc}) for config: {config_path!r}"
            raise RuntimeError(msg)
        self._redact_initialized = True

    def _setup_signatures(self) -> None:
        """Declare C function signatures for type safety."""
        assert self._lib is not None
        lib = self._lib
        lib.policy_init.argtypes = [c_char_p]
        lib.policy_init.restype = c_int

        lib.classify_input.argtypes = [c_char_p, POINTER(CClassifyResult)]
        lib.classify_input.restype = c_int

        lib.decide_route.argtypes = [c_int, c_int, c_int]
        lib.decide_route.restype = c_int

        lib.redact_init.argtypes = [c_char_p]
        lib.redact_init.restype = c_int

        lib.redact_text.argtypes = [c_char_p, POINTER(CRedactResult)]
        lib.redact_text.restype = c_int

        lib.policy_cleanup.argtypes = []
        lib.policy_cleanup.restype = None

        lib.redact_cleanup.argtypes = []
        lib.redact_cleanup.restype = None

    def classify(self, text: str) -> ClassificationResult:
        """Classify input using C regex engine.

        Args:
            text: The user prompt to classify.

        Returns:
            Classification result with risk level and matched patterns.
        """
        result = CClassifyResult()
        ctypes.memset(ctypes.byref(result), 0, ctypes.sizeof(result))

        assert self._lib is not None
        rc = self._lib.classify_input(text.encode("utf-8"), ctypes.byref(result))
        if rc != 0:
            msg = f"classify_input failed (rc={rc})"
            raise RuntimeError(msg)

        risk_level = _RISK_MAP.get(result.risk_level, RiskLevel.NORMAL)

        reasons = [
            result.reasons[i].value.decode("utf-8", errors="replace")
            for i in range(result.reason_count)
        ]

        patterns = [
            result.patterns[i].value.decode("utf-8", errors="replace")
            for i in range(result.pattern_count)
        ]

        return ClassificationResult(
            risk_level=risk_level,
            reasons=reasons,
            matched_patterns=patterns,
        )

    def redact(self, text: str) -> RedactionResult:
        """Redact sensitive data using C regex engine.

        Args:
            text: The input text to redact.

        Returns:
            Redaction result with sanitized text and metadata.
        """
        result = CRedactResult()
        ctypes.memset(ctypes.byref(result), 0, ctypes.sizeof(result))

        assert self._lib is not None
        rc = self._lib.redact_text(text.encode("utf-8"), ctypes.byref(result))
        if rc != 0:
            msg = f"redact_text failed (rc={rc})"
            raise RuntimeError(msg)

        redacted_text = result.redacted_text.decode("utf-8", errors="replace")

        redacted_types = [
            result.redacted_types[i].value.decode("utf-8", errors="replace")
            for i in range(result.type_count)
        ]

        return RedactionResult(
            redacted_text=redacted_text,
            redaction_count=result.redaction_count,
            redacted_types=redacted_types,
        )

    def decide_route(
        self,
        risk_level: RiskLevel,
        trust_level: EndpointTrustLevel,
        *,
        force_redact: bool = False,
    ) -> RouteDecision:
        """Determine routing using C decide_route function.

        Args:
            risk_level: Input risk classification result.
            trust_level: Trust level of the LLM endpoint.
            force_redact: Force redaction for PRIVATE_CLOUD endpoints.

        Returns:
            Routing decision based on the trust matrix.
        """
        risk_int = {
            RiskLevel.NORMAL: 0,
            RiskLevel.SENSITIVE: 1,
            RiskLevel.BLOCKED: 2,
        }[risk_level]
        trust_int = _TRUST_MAP[trust_level]
        force_int = 1 if force_redact else 0

        assert self._lib is not None
        route_int = self._lib.decide_route(risk_int, trust_int, force_int)
        return _ROUTE_MAP.get(route_int, RouteDecision.REJECT)

    def __del__(self) -> None:
        """Clean up C engine resources."""
        with suppress(Exception):
            self.close()

    def close(self) -> None:
        """Clean up C engine resources once."""
        if self._closed or self._lib is None:
            return
        lib = self._lib
        if self._redact_initialized:
            lib.redact_cleanup()
            self._redact_initialized = False
        if self._policy_initialized:
            lib.policy_cleanup()
            self._policy_initialized = False
        self._closed = True
