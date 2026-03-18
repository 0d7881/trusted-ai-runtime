"""Pure Python prompt encoder for secure inference."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[\u4e00-\u9fff]")
_BIGRAM_SEPARATOR = "__"


def _normalize_token(token: str) -> str:
    if token.isascii():
        return token.lower()
    return token


def _with_bigrams(tokens: list[str]) -> list[str]:
    if len(tokens) < 2:
        return list(tokens)

    combined = list(tokens)
    for index in range(len(tokens) - 1):
        pair = f"{tokens[index]}{_BIGRAM_SEPARATOR}{tokens[index + 1]}"
        if len(pair) < 64:
            combined.append(pair)
    return combined


@dataclass(frozen=True)
class RiskEncoder:
    """Frozen encoder artifact used in Normal World."""

    feature_dim: int
    max_tokens: int
    vocab: dict[str, tuple[float, ...]]
    unknown_embedding: tuple[float, ...]
    bias: tuple[float, ...]

    def encode_prompt(self, text: str) -> tuple[float, ...]:
        """Encode a prompt into the fixed-size feature vector."""
        tokens = [_normalize_token(token) for token in _TOKEN_RE.findall(text)]
        features = list(self.bias)
        if not tokens:
            return tuple(features)

        used = tokens[: self.max_tokens]
        encoded_tokens = _with_bigrams(used)
        scale = 1.0 / len(encoded_tokens)
        for token in encoded_tokens:
            embedding = self.vocab.get(token, self.unknown_embedding)
            for index, value in enumerate(embedding):
                features[index] += value * scale
        return tuple(features)


def _parse_vector(raw: object, feature_dim: int, field: str) -> tuple[float, ...]:
    if not isinstance(raw, list) or len(raw) != feature_dim:
        msg = f"Invalid {field} vector length in encoder artifact"
        raise RuntimeError(msg)
    return tuple(float(value) for value in raw)


def _parse_vocab(raw: object, feature_dim: int) -> dict[str, tuple[float, ...]]:
    if not isinstance(raw, dict):
        msg = "Invalid vocab in encoder artifact"
        raise RuntimeError(msg)

    vocab: dict[str, tuple[float, ...]] = {}
    for token, vector in raw.items():
        if not isinstance(token, str):
            msg = "Non-string token in encoder artifact vocab"
            raise RuntimeError(msg)
        vocab[token] = _parse_vector(vector, feature_dim, f"vocab[{token}]")
    return vocab


@lru_cache(maxsize=8)
def load_risk_encoder(path: str) -> RiskEncoder:
    """Load and cache a frozen encoder artifact from disk."""
    artifact = json.loads(Path(path).read_text(encoding="utf-8"))
    feature_dim = int(artifact["feature_dim"])
    max_tokens = int(artifact.get("max_tokens", 64))
    if feature_dim <= 0 or max_tokens <= 0:
        msg = "Encoder artifact dimensions must be positive"
        raise RuntimeError(msg)

    return RiskEncoder(
        feature_dim=feature_dim,
        max_tokens=max_tokens,
        vocab=_parse_vocab(artifact["vocab"], feature_dim),
        unknown_embedding=_parse_vector(
            artifact["unknown_embedding"],
            feature_dim,
            "unknown_embedding",
        ),
        bias=_parse_vector(artifact["bias"], feature_dim, "bias"),
    )
