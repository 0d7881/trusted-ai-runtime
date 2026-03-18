"""Shared data structures for the secure inference tooling."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Example:
    text: str
    label: str


@dataclass(frozen=True)
class EncoderArtifact:
    feature_dim: int
    max_tokens: int
    vocab: dict[str, list[float]]
    unknown_embedding: list[float]
    bias: list[float]


@dataclass(frozen=True)
class HeadWeights:
    input_dim: int
    hidden_dim: int
    output_dim: int
    w1: list[float]
    b1: list[float]
    w2: list[float]
    b2: list[float]


@dataclass(frozen=True)
class TrainingBundle:
    encoder: EncoderArtifact
    head: HeadWeights
    metadata: dict[str, int | float | str]
