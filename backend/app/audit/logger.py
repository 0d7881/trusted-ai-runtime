"""Hash-chain JSONL audit logger.

Records runtime events as append-only JSONL with SHA-256 hash chaining
for tamper detection. Never stores plaintext sensitive data — only
SHA-256 hashes of original prompts.

The audit module must NOT import from models, policy, llm, or api layers
(enforced by import-linter). All fields use primitive types.
"""

import hashlib
import json
import logging
from dataclasses import asdict, dataclass
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass
class AuditEvent:
    """A single auditable runtime event.

    Attributes:
        timestamp: ISO 8601 timestamp of the event.
        request_id: Unique request identifier.
        risk_level: Risk classification result (as string).
        route_decision: Routing decision (as string).
        redaction_applied: Whether redaction was performed.
        model: LLM model name used.
        latency_ms: Request processing time in milliseconds.
        prompt_hash: SHA-256 hash of the original prompt.
        prev_hash: Hash of the previous audit entry (chain link).
        error: Error message if the request failed, None otherwise.
    """

    timestamp: str
    request_id: str
    risk_level: str
    route_decision: str
    redaction_applied: bool
    model: str
    latency_ms: float
    prompt_hash: str
    prev_hash: str
    action_digest: str | None = None
    decision_binding_digest: str | None = None
    action_intent_digest: str | None = None
    egress_intent_digest: str | None = None
    execution_binding_digest: str | None = None
    execution_lineage_digest: str | None = None
    execution_mode: str | None = None
    execution_input_origin: str | None = None
    protected_components: tuple[str, ...] | None = None
    intent_adjudication_digest: str | None = None
    intent_reason_codes: tuple[str, ...] | None = None
    intent_source: str | None = None
    error: str | None = None
    hmac_signature: str | None = None


def hash_prompt(text: str) -> str:
    """Compute SHA-256 hex digest of a prompt.

    Args:
        text: The original prompt text.

    Returns:
        Hex-encoded SHA-256 hash string.
    """
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class AuditLogger:
    """Append-only JSONL logger with hash-chain integrity.

    Each log line includes the SHA-256 hash of the previous line,
    forming a chain that makes silent tampering detectable.
    """

    def __init__(self, log_path: str) -> None:
        """Initialize the audit logger.

        Creates the parent directory if it does not exist and resumes the
        hash chain from the last entry in the existing log file.

        Args:
            log_path: File path for the JSONL audit log.
        """
        self._log_path = Path(log_path)
        self._log_path.parent.mkdir(parents=True, exist_ok=True)
        self._prev_hash = self._read_last_hash()

    def _read_last_hash(self) -> str:
        """Read the last line of the log file and compute its hash.

        This allows a new AuditLogger instance to resume the hash chain
        from where the previous instance left off.

        Returns:
            SHA-256 hash of the last log line, or all-zeros if the file
            does not exist, is empty, or cannot be read.
        """
        genesis = "0" * 64
        try:
            if not self._log_path.exists() or self._log_path.stat().st_size == 0:
                return genesis
            last_line = ""
            with self._log_path.open("r", encoding="utf-8") as f:
                for line in f:
                    stripped = line.rstrip("\n")
                    if stripped:
                        last_line = stripped
            if not last_line:
                return genesis
            return self._compute_line_hash(last_line)
        except OSError:
            logger.exception("Failed to read existing audit log for chain resume")
            return genesis

    def _compute_line_hash(self, line: str) -> str:
        """Compute SHA-256 hash of a JSONL line for chain continuity.

        Args:
            line: The JSON string to hash.

        Returns:
            Hex-encoded SHA-256 hash.
        """
        return hashlib.sha256(line.encode("utf-8")).hexdigest()

    async def log_event(self, event: AuditEvent) -> None:
        """Append an audit event to the JSONL log.

        Updates the event's prev_hash with the current chain value,
        then appends the serialized event and advances the chain.

        Args:
            event: The audit event to record.
        """
        event.prev_hash = self._prev_hash
        line = json.dumps(asdict(event), ensure_ascii=False)
        self._prev_hash = self._compute_line_hash(line)

        try:
            with self._log_path.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            logger.exception("Failed to write audit log")
