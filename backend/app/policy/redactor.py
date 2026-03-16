"""Sensitive data redactor for the runtime policy layer.

Replaces PII patterns (email, phone, ID card, IP, API tokens) with
deterministic placeholders. Longer patterns are matched first to avoid
partial-match collisions (e.g. an 18-digit ID card being partially
matched as a phone number).
"""

import re
from dataclasses import dataclass, field

# ---------------------------------------------------------------------------
# Redaction rules: (compiled_pattern, placeholder)
# Ordered longest-match-first to prevent partial replacement.
# ---------------------------------------------------------------------------

_REDACTION_RULES: list[tuple[re.Pattern[str], str, str]] = [
    # 18-digit ID card — must precede phone (11 digits)
    (re.compile(r"\d{17}[\dXx]"), "[ID_NUMBER]", "id_number"),
    # API token / secret (32+ alphanumeric chars)
    (re.compile(r"[A-Za-z0-9]{32,}"), "[API_TOKEN]", "api_token"),
    # Email address
    (
        re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
        "[EMAIL]",
        "email",
    ),
    # Chinese mobile phone
    (re.compile(r"1[3-9]\d{9}"), "[PHONE]", "phone"),
    # IPv4 address
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "[IP_ADDRESS]", "ip_address"),
]


@dataclass(frozen=True)
class RedactionResult:
    """Result of sensitive data redaction.

    Attributes:
        redacted_text: The text with sensitive data replaced by placeholders.
        redaction_count: Total number of replacements made.
        redacted_types: Types of sensitive data that were redacted.
    """

    redacted_text: str
    redaction_count: int = 0
    redacted_types: list[str] = field(default_factory=list)


def redact_text(text: str) -> RedactionResult:
    """Replace sensitive data in text with deterministic placeholders.

    Applies redaction rules in order: longest patterns first to avoid
    partial-match collisions. Pure function with no side effects.

    Args:
        text: The input text to redact.

    Returns:
        Redaction result with sanitized text and replacement metadata.
    """
    if not text:
        return RedactionResult(redacted_text=text)

    total_count = 0
    matched_types: list[str] = []
    result = text

    for pattern, placeholder, type_name in _REDACTION_RULES:
        new_result, count = pattern.subn(placeholder, result)
        if count > 0:
            total_count += count
            if type_name not in matched_types:
                matched_types.append(type_name)
            result = new_result

    return RedactionResult(
        redacted_text=result,
        redaction_count=total_count,
        redacted_types=matched_types,
    )


def find_sensitive_values(text: str) -> list[str]:
    """Return unique sensitive substrings discovered in the input text.

    Args:
        text: The source text to inspect.

    Returns:
        Unique matched substrings in longest-rule-first order.
    """
    if not text:
        return []

    matches: list[str] = []
    for pattern, _, _ in _REDACTION_RULES:
        for match in pattern.finditer(text):
            value = match.group(0)
            if value not in matches:
                matches.append(value)
    return matches
