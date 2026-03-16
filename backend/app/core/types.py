"""Core domain types for the Trusted AI Runtime."""

from enum import StrEnum


class RiskLevel(StrEnum):
    """Classification of input risk level."""

    NORMAL = "normal"
    SENSITIVE = "sensitive"
    BLOCKED = "blocked"


class RouteDecision(StrEnum):
    """Routing decision after risk classification."""

    FORWARD = "forward"
    REDACT_FORWARD = "redact_forward"
    REJECT = "reject"


class EndpointTrustLevel(StrEnum):
    """Trust level of the LLM endpoint.

    Determines whether sensitive data needs redaction before forwarding.
    LOCAL means data never leaves the device; PUBLIC_CLOUD means data
    crosses a trust boundary to a third-party API.
    """

    LOCAL = "local"
    PRIVATE_CLOUD = "private_cloud"
    PUBLIC_CLOUD = "public_cloud"


class OutputAction(StrEnum):
    """Action taken after output safety evaluation."""

    ALLOW = "allow"
    REDACT = "redact"
    FILTER = "filter"


class AttestationState(StrEnum):
    """Attestation evidence state for the Secure World runtime."""

    NOT_APPLICABLE = "not_applicable"
    MEASURED = "measured"
    VERIFIED = "verified"
    FAILED = "failed"


class RiskSource(StrEnum):
    """Source of the final risk decision."""

    RULES = "rules"
    RULES_AND_SECURE_HEAD = "rules+secure_head"
    RULES_AND_ACTION_INTENT = "rules+action_intent"
    RULES_SECURE_HEAD_AND_ACTION_INTENT = "rules+secure_head+action_intent"
