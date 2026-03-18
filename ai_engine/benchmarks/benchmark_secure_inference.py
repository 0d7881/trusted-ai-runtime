"""Benchmark the secure inference vertical slice offline."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ai_engine.common.model_utils import (
    evaluate_bundle,
    load_encoder_artifact,
    load_head_artifact,
    read_jsonl,
)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--eval", default="sample_data/classification/risk_eval.jsonl")
    parser.add_argument("--encoder", default="artifacts/secure_inference/risk_encoder.json")
    parser.add_argument("--head", default="artifacts/secure_inference/risk_head.bin")
    parser.add_argument("--threshold", type=float, default=0.55)
    args = parser.parse_args()

    encoder = load_encoder_artifact(args.encoder)
    head = load_head_artifact(args.head)
    metrics = evaluate_bundle(read_jsonl(args.eval), encoder, head, threshold=args.threshold)
    print(json.dumps(metrics, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
