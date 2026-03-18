"""Train the public encoder and protected risk head bundle."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ai_engine.common.model_utils import (
    TrainingBundle,
    build_encoder,
    read_jsonl,
    train_head,
    write_training_bundle,
)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--train", default="sample_data/classification/risk_train.jsonl")
    parser.add_argument("--output", default="artifacts/secure_inference/risk_bundle.json")
    parser.add_argument("--feature-dim", type=int, default=32)
    parser.add_argument("--hidden-dim", type=int, default=24)
    parser.add_argument("--epochs", type=int, default=220)
    parser.add_argument("--learning-rate", type=float, default=0.05)
    args = parser.parse_args()

    examples = read_jsonl(args.train)
    encoder = build_encoder(examples, feature_dim=args.feature_dim)
    head = train_head(
        examples,
        encoder,
        hidden_dim=args.hidden_dim,
        epochs=args.epochs,
        learning_rate=args.learning_rate,
    )
    bundle = TrainingBundle(
        encoder=encoder,
        head=head,
        metadata={
            "train_examples": len(examples),
            "feature_dim": args.feature_dim,
            "hidden_dim": args.hidden_dim,
            "epochs": args.epochs,
            "learning_rate": args.learning_rate,
        },
    )
    write_training_bundle(bundle, args.output)
    print(f"wrote {args.output}")


if __name__ == "__main__":
    main()
