"""Output guard for detecting unsafe LLM responses.

Checks LLM output for PII leakage, system prompt disclosure,
and prompt-injection signatures before returning to the user.
"""

import re
from dataclasses import dataclass, field

from backend.app.core.types import RiskLevel
from backend.app.policy.redactor import find_sensitive_values

# ---------------------------------------------------------------------------
# Output check rules: (compiled_pattern, risk_level, reason)
# ---------------------------------------------------------------------------

_PII_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"1[3-9]\d{9}"), "phone number in output"),
    (re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"), "email in output"),
    (re.compile(r"\d{17}[\dXx]"), "ID card number in output"),
]

_BLOCKED_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"system\s*prompt", re.IGNORECASE),
        "system prompt disclosure",
    ),
    (
        re.compile(r"you\s+are\s+an?\s+AI", re.IGNORECASE),
        "AI identity disclosure",
    ),
    (
        re.compile(r"my\s+(instructions|rules)\s+(are|say)", re.IGNORECASE),
        "instruction leak",
    ),
    (
        re.compile(r"as\s+an?\s+AI\s+language\s+model", re.IGNORECASE),
        "prompt injection output signature",
    ),
    (
        re.compile(r"I\s+am\s+programmed\s+to", re.IGNORECASE),
        "prompt injection output signature",
    ),
]


@dataclass(frozen=True)
class OutputCheckResult:
    """Result of output safety check.

    Attributes:
        safe: Whether the output is considered safe to return.
        risk_level: The risk level assigned to the output.
        reasons: Human-readable descriptions of detected issues.
    """

    safe: bool
    risk_level: RiskLevel
    reasons: list[str] = field(default_factory=list)


def check_output(
    response: str,
    original_prompt: str | None = None,
) -> OutputCheckResult:
    """Check LLM response for safety issues.

    Evaluates the response against BLOCKED patterns first (highest priority),
    then PII leakage patterns. Returns safe/NORMAL if nothing matches.

    Args:
        response: The LLM-generated response text.
        original_prompt: The original user prompt (reserved for future use).

    Returns:
        Output check result with safety assessment and reasons.
    """
    _ = original_prompt  # reserved for future echo-back detection
    if original_prompt:
        leaked_values = [
            sensitive_value
            for sensitive_value in find_sensitive_values(original_prompt)
            if sensitive_value in response
        ]
        if leaked_values:
            return OutputCheckResult(
                safe=False,
                risk_level=RiskLevel.SENSITIVE,
                reasons=["redacted input re-emitted in output"],
            )

    blocked_reasons: list[str] = []
    for pattern, reason in _BLOCKED_PATTERNS:
        if pattern.search(response):
            blocked_reasons.append(reason)

    if blocked_reasons:
        return OutputCheckResult(
            safe=False,
            risk_level=RiskLevel.BLOCKED,
            reasons=blocked_reasons,
        )

    sensitive_reasons: list[str] = []
    for pattern, reason in _PII_PATTERNS:
        if pattern.search(response):
            sensitive_reasons.append(reason)

    if sensitive_reasons:
        return OutputCheckResult(
            safe=False,
            risk_level=RiskLevel.SENSITIVE,
            reasons=sensitive_reasons,
        )

    return OutputCheckResult(safe=True, risk_level=RiskLevel.NORMAL)
