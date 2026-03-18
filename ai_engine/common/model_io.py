"""Artifact serialization helpers for the secure inference tooling."""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import cast

from ai_engine.common.model_artifacts import EncoderArtifact, HeadWeights, TrainingBundle

Scalar = int | float | str


def _load_int(value: object) -> int:
    return int(cast(Scalar, value))


def _load_float_list(value: object) -> list[float]:
    return [float(item) for item in cast(list[Scalar], value)]


def _load_vocab(value: object) -> dict[str, list[float]]:
    return {
        key: [float(item) for item in vector]
        for key, vector in cast(dict[str, list[Scalar]], value).items()
    }


def bundle_to_dict(bundle: TrainingBundle) -> dict[str, object]:
    return {
        "encoder": {
            "feature_dim": bundle.encoder.feature_dim,
            "max_tokens": bundle.encoder.max_tokens,
            "vocab": bundle.encoder.vocab,
            "unknown_embedding": bundle.encoder.unknown_embedding,
            "bias": bundle.encoder.bias,
        },
        "head": {
            "input_dim": bundle.head.input_dim,
            "hidden_dim": bundle.head.hidden_dim,
            "output_dim": bundle.head.output_dim,
            "w1": bundle.head.w1,
            "b1": bundle.head.b1,
            "w2": bundle.head.w2,
            "b2": bundle.head.b2,
        },
        "metadata": bundle.metadata,
    }


def bundle_from_dict(raw: dict[str, object]) -> TrainingBundle:
    encoder_raw = cast(dict[str, object], raw["encoder"])
    head_raw = cast(dict[str, object], raw["head"])
    metadata = cast(dict[str, Scalar], raw["metadata"])
    return TrainingBundle(
        encoder=EncoderArtifact(
            feature_dim=_load_int(encoder_raw["feature_dim"]),
            max_tokens=_load_int(encoder_raw["max_tokens"]),
            vocab=_load_vocab(encoder_raw["vocab"]),
            unknown_embedding=_load_float_list(encoder_raw["unknown_embedding"]),
            bias=_load_float_list(encoder_raw["bias"]),
        ),
        head=HeadWeights(
            input_dim=_load_int(head_raw["input_dim"]),
            hidden_dim=_load_int(head_raw["hidden_dim"]),
            output_dim=_load_int(head_raw["output_dim"]),
            w1=_load_float_list(head_raw["w1"]),
            b1=_load_float_list(head_raw["b1"]),
            w2=_load_float_list(head_raw["w2"]),
            b2=_load_float_list(head_raw["b2"]),
        ),
        metadata={key: value for key, value in metadata.items()},
    )


def write_training_bundle(bundle: TrainingBundle, path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(
        json.dumps(bundle_to_dict(bundle), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )


def read_training_bundle(path: str) -> TrainingBundle:
    return bundle_from_dict(json.loads(Path(path).read_text(encoding="utf-8")))


def write_encoder_artifact(encoder: EncoderArtifact, path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "feature_dim": encoder.feature_dim,
        "max_tokens": encoder.max_tokens,
        "vocab": encoder.vocab,
        "unknown_embedding": encoder.unknown_embedding,
        "bias": encoder.bias,
    }
    Path(path).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def load_encoder_artifact(path: str) -> EncoderArtifact:
    raw = cast(dict[str, object], json.loads(Path(path).read_text(encoding="utf-8")))
    return EncoderArtifact(
        feature_dim=_load_int(raw["feature_dim"]),
        max_tokens=_load_int(raw["max_tokens"]),
        vocab=_load_vocab(raw["vocab"]),
        unknown_embedding=_load_float_list(raw["unknown_embedding"]),
        bias=_load_float_list(raw["bias"]),
    )


def write_head_artifact(head: HeadWeights, path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with Path(path).open("wb") as file:
        file.write(
            struct.pack("<4sIIII", b"SIRH", 1, head.input_dim, head.hidden_dim, head.output_dim)
        )
        for value in head.w1:
            file.write(struct.pack("<f", value))
        for value in head.b1:
            file.write(struct.pack("<f", value))
        for value in head.w2:
            file.write(struct.pack("<f", value))
        for value in head.b2:
            file.write(struct.pack("<f", value))


def load_head_artifact(path: str) -> HeadWeights:
    raw = Path(path).read_bytes()
    magic, version, input_dim, hidden_dim, output_dim = struct.unpack("<4sIIII", raw[:20])
    if magic != b"SIRH" or version != 1:
        msg = "Invalid risk head artifact"
        raise RuntimeError(msg)

    offset = 20
    w1_count = input_dim * hidden_dim
    b1_count = hidden_dim
    w2_count = hidden_dim * output_dim
    b2_count = output_dim

    def unpack_floats(count: int) -> list[float]:
        nonlocal offset
        size = count * 4
        values = list(struct.unpack(f"<{count}f", raw[offset : offset + size]))
        offset += size
        return values

    return HeadWeights(
        input_dim=input_dim,
        hidden_dim=hidden_dim,
        output_dim=output_dim,
        w1=unpack_floats(w1_count),
        b1=unpack_floats(b1_count),
        w2=unpack_floats(w2_count),
        b2=unpack_floats(b2_count),
    )
