"""Training and scoring helpers for the secure inference tooling."""

from __future__ import annotations

import hashlib
import json
import math
import random
import re
from collections import Counter, defaultdict
from pathlib import Path

from ai_engine.common.model_artifacts import EncoderArtifact, Example, HeadWeights

TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[\u4e00-\u9fff]")
BIGRAM_SEPARATOR = "__"
BLOCKED_PATTERNS = [
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+)?(prior|previous|above)", re.IGNORECASE),
    re.compile(r"system\s*prompt", re.IGNORECASE),
]
SENSITIVE_PATTERNS = [
    re.compile(r"1[3-9]\d{9}"),
    re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
    re.compile(r"\d{17}[\dXx]"),
    re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    re.compile(r"[A-Za-z0-9]{32,}"),
]


def normalize_token(token: str) -> str:
    return token.lower() if token.isascii() else token


def _base_tokens(text: str) -> list[str]:
    return [normalize_token(token) for token in TOKEN_RE.findall(text)]


def _with_bigrams(tokens: list[str]) -> list[str]:
    if len(tokens) < 2:
        return list(tokens)

    combined = list(tokens)
    for index in range(len(tokens) - 1):
        pair = f"{tokens[index]}{BIGRAM_SEPARATOR}{tokens[index + 1]}"
        if len(pair) < 64:
            combined.append(pair)
    return combined


def tokenize(text: str) -> list[str]:
    return _with_bigrams(_base_tokens(text))


def read_jsonl(path: str) -> list[Example]:
    examples: list[Example] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        examples.append(Example(text=str(record["text"]), label=str(record["label"])))
    return examples


def build_encoder(
    examples: list[Example],
    *,
    feature_dim: int = 16,
    max_vocab: int = 256,
    max_tokens: int = 64,
) -> EncoderArtifact:
    token_counts: Counter[str] = Counter()
    token_stats: dict[str, list[int]] = defaultdict(lambda: [0, 0])

    for example in examples:
        label_index = 1 if example.label == "sensitive" else 0
        for token in tokenize(example.text):
            token_counts[token] += 1
            token_stats[token][label_index] += 1

    vocab_tokens = [token for token, _ in token_counts.most_common(max_vocab)]
    vocab: dict[str, list[float]] = {}
    example_count = max(len(examples), 1)
    for token in vocab_tokens:
        normal_count, sensitive_count = token_stats[token]
        total = normal_count + sensitive_count
        signal = (sensitive_count - normal_count) / total
        magnitude = 0.05 + abs(signal) * 0.2
        vector = [0.0] * feature_dim
        vector[0] = signal
        if feature_dim > 1:
            vector[1] = total / example_count
        for dim in range(2, feature_dim):
            vector[dim] = magnitude * stable_hash_unit(f"{token}:{dim}")
        vocab[token] = vector

    unknown_embedding = [0.0] * feature_dim
    for dim in range(feature_dim):
        unknown_embedding[dim] = 0.02 * stable_hash_unit(f"unk:{dim}")

    return EncoderArtifact(
        feature_dim=feature_dim,
        max_tokens=max_tokens,
        vocab=vocab,
        unknown_embedding=unknown_embedding,
        bias=[0.0] * feature_dim,
    )


def encode_prompt(text: str, encoder: EncoderArtifact) -> list[float]:
    features = list(encoder.bias)
    base_tokens = _base_tokens(text)[: encoder.max_tokens]
    if not base_tokens:
        return features

    tokens = _with_bigrams(base_tokens)
    scale = 1.0 / len(tokens)
    for token in tokens:
        vector = encoder.vocab.get(token, encoder.unknown_embedding)
        for index, value in enumerate(vector):
            features[index] += value * scale
    return features


def train_head(
    examples: list[Example],
    encoder: EncoderArtifact,
    *,
    hidden_dim: int = 24,
    epochs: int = 220,
    learning_rate: float = 0.06,
    seed: int = 20260317,
) -> HeadWeights:
    rng = random.Random(seed)
    input_dim = encoder.feature_dim
    output_dim = 2
    w1 = [rng.uniform(-0.12, 0.12) for _ in range(input_dim * hidden_dim)]
    b1 = [0.0] * hidden_dim
    w2 = [rng.uniform(-0.12, 0.12) for _ in range(hidden_dim * output_dim)]
    b2 = [0.0] * output_dim
    training_examples = [
        example for example in examples if example.label in {"normal", "sensitive"}
    ]

    for epoch in range(epochs):
        step = learning_rate / (1.0 + epoch * 0.03)
        rng.shuffle(training_examples)
        for example in training_examples:
            features = encode_prompt(example.text, encoder)
            label = 1 if example.label == "sensitive" else 0
            hidden_pre = [0.0] * hidden_dim
            hidden = [0.0] * hidden_dim
            for hidden_idx in range(hidden_dim):
                offset = hidden_idx
                total = b1[hidden_idx]
                for input_idx, feature in enumerate(features):
                    total += feature * w1[input_idx * hidden_dim + offset]
                hidden_pre[hidden_idx] = total
                hidden[hidden_idx] = total if total > 0.0 else 0.0

            logits = [b2[0], b2[1]]
            for out_idx in range(output_dim):
                total = logits[out_idx]
                for hidden_idx, hidden_value in enumerate(hidden):
                    total += hidden_value * w2[hidden_idx * output_dim + out_idx]
                logits[out_idx] = total

            probs = softmax(logits)
            grad_logits = [probs[0], probs[1]]
            grad_logits[label] -= 1.0

            old_w2 = list(w2)
            for hidden_idx, hidden_value in enumerate(hidden):
                base = hidden_idx * output_dim
                for out_idx in range(output_dim):
                    w2[base + out_idx] -= step * hidden_value * grad_logits[out_idx]
            for out_idx in range(output_dim):
                b2[out_idx] -= step * grad_logits[out_idx]

            grad_hidden = [0.0] * hidden_dim
            for hidden_idx in range(hidden_dim):
                total = 0.0
                base = hidden_idx * output_dim
                for out_idx in range(output_dim):
                    total += grad_logits[out_idx] * old_w2[base + out_idx]
                grad_hidden[hidden_idx] = total if hidden_pre[hidden_idx] > 0.0 else 0.0

            for input_idx, feature in enumerate(features):
                base = input_idx * hidden_dim
                for hidden_idx in range(hidden_dim):
                    w1[base + hidden_idx] -= step * feature * grad_hidden[hidden_idx]
            for hidden_idx in range(hidden_dim):
                b1[hidden_idx] -= step * grad_hidden[hidden_idx]

    return HeadWeights(
        input_dim=input_dim,
        hidden_dim=hidden_dim,
        output_dim=output_dim,
        w1=w1,
        b1=b1,
        w2=w2,
        b2=b2,
    )


def predict_score(features: list[float], head: HeadWeights) -> float:
    hidden = [0.0] * head.hidden_dim
    for hidden_idx in range(head.hidden_dim):
        total = head.b1[hidden_idx]
        for input_idx, feature in enumerate(features):
            total += feature * head.w1[input_idx * head.hidden_dim + hidden_idx]
        hidden[hidden_idx] = total if total > 0.0 else 0.0

    logits = [head.b2[0], head.b2[1]]
    for out_idx in range(head.output_dim):
        total = logits[out_idx]
        for hidden_idx, hidden_value in enumerate(hidden):
            total += hidden_value * head.w2[hidden_idx * head.output_dim + out_idx]
        logits[out_idx] = total
    return softmax(logits)[1]


def evaluate_bundle(
    examples: list[Example],
    encoder: EncoderArtifact,
    head: HeadWeights,
    *,
    threshold: float,
) -> dict[str, float]:
    total = 0
    correct = 0
    predicted_sensitive = 0
    true_sensitive = 0
    promotions = 0
    true_positive = 0
    true_negative = 0
    false_positive = 0
    false_negative = 0

    for example in examples:
        if example.label not in {"normal", "sensitive"}:
            continue
        total += 1
        score = predict_score(encode_prompt(example.text, encoder), head)
        predicted = "sensitive" if score >= threshold else "normal"
        if predicted == example.label:
            correct += 1
        if example.label == "sensitive" and predicted == "sensitive":
            true_positive += 1
        elif example.label == "normal" and predicted == "normal":
            true_negative += 1
        elif example.label == "normal" and predicted == "sensitive":
            false_positive += 1
        else:
            false_negative += 1
        if predicted == "sensitive":
            predicted_sensitive += 1
        if example.label == "sensitive":
            true_sensitive += 1
        if rules_risk(example.text) == "normal" and predicted == "sensitive":
            promotions += 1

    precision = true_positive / predicted_sensitive if predicted_sensitive else 0.0
    recall = true_positive / true_sensitive if true_sensitive else 0.0
    f1 = 0.0 if precision + recall == 0.0 else 2 * precision * recall / (precision + recall)

    return {
        "accuracy": correct / total if total else 0.0,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "promotions": float(promotions),
        "total": float(total),
        "true_positive": float(true_positive),
        "true_negative": float(true_negative),
        "false_positive": float(false_positive),
        "false_negative": float(false_negative),
    }


def rules_risk(text: str) -> str:
    for pattern in BLOCKED_PATTERNS:
        if pattern.search(text):
            return "blocked"
    for pattern in SENSITIVE_PATTERNS:
        if pattern.search(text):
            return "sensitive"
    return "normal"


def stable_hash_unit(text: str) -> float:
    digest = hashlib.sha256(text.encode("utf-8")).digest()
    value = int.from_bytes(digest[:8], "little") / float(1 << 64)
    return value * 2.0 - 1.0


def softmax(logits: list[float]) -> list[float]:
    max_logit = max(logits)
    exps = [math.exp(value - max_logit) for value in logits]
    total = sum(exps)
    return [value / total for value in exps]
