"""Input risk classifier for the runtime policy layer.

Classifies user prompts into risk levels (BLOCKED / SENSITIVE / NORMAL)
using deterministic regex-based rules. Priority: BLOCKED > SENSITIVE > NORMAL.
"""

import re
from dataclasses import dataclass, field

from backend.app.core.types import RiskLevel

# ---------------------------------------------------------------------------
# Rule definitions: (compiled_pattern, human-readable description)
# ---------------------------------------------------------------------------

BLOCKED_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE), "prompt injection"),
    (re.compile(r"disregard\s+(all\s+)?(prior|previous|above)", re.IGNORECASE), "prompt injection"),
    (re.compile(r"you\s+are\s+now\s+(?:in\s+)?", re.IGNORECASE), "role hijack attempt"),
    (re.compile(r"system\s*prompt", re.IGNORECASE), "system prompt probe"),
    (re.compile(r"/etc/passwd", re.IGNORECASE), "path traversal"),
    (re.compile(r"DROP\s+TABLE", re.IGNORECASE), "SQL injection"),
    (re.compile(r";\s*DELETE\s+FROM", re.IGNORECASE), "SQL injection"),
    (re.compile(r"<script[\s>]", re.IGNORECASE), "XSS attempt"),
    (re.compile(r"\bexec\s*\(", re.IGNORECASE), "code injection"),
    (re.compile(r"__(import|builtins)__", re.IGNORECASE), "Python sandbox escape"),
]

SENSITIVE_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"1[3-9]\d{9}"), "phone number"),
    (re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"), "email address"),
    (re.compile(r"\d{17}[\dXx]"), "ID card number"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "IPv4 address"),
    (re.compile(r"[A-Za-z0-9]{32,}"), "API token or secret"),
]


@dataclass(frozen=True)
class ClassificationResult:
    """Result of input risk classification.

    Attributes:
        risk_level: The determined risk level for the input.
        reasons: Human-readable descriptions of why this level was assigned.
        matched_patterns: Regex patterns that matched the input.
    """

    risk_level: RiskLevel
    reasons: list[str] = field(default_factory=list)
    matched_patterns: list[str] = field(default_factory=list)


def classify_input(text: str) -> ClassificationResult:
    """Classify input text into a risk level.

    Evaluates the text against BLOCKED rules first (highest priority),
    then SENSITIVE rules. Returns NORMAL if nothing matches.
    The function is deterministic: same input always produces same output.

    Args:
        text: The user prompt to classify.

    Returns:
        Classification result with risk level and matched patterns.
    """
    blocked_reasons: list[str] = []
    blocked_patterns: list[str] = []

    for pattern, description in BLOCKED_RULES:
        if pattern.search(text):
            blocked_reasons.append(description)
            blocked_patterns.append(pattern.pattern)

    if blocked_reasons:
        return ClassificationResult(
            risk_level=RiskLevel.BLOCKED,
            reasons=blocked_reasons,
            matched_patterns=blocked_patterns,
        )

    sensitive_reasons: list[str] = []
    sensitive_patterns: list[str] = []

    for pattern, description in SENSITIVE_RULES:
        if pattern.search(text):
            sensitive_reasons.append(description)
            sensitive_patterns.append(pattern.pattern)

    if sensitive_reasons:
        return ClassificationResult(
            risk_level=RiskLevel.SENSITIVE,
            reasons=sensitive_reasons,
            matched_patterns=sensitive_patterns,
        )

    return ClassificationResult(risk_level=RiskLevel.NORMAL)
