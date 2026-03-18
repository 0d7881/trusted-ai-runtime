"""Export deployable encoder JSON and protected head binary."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ai_engine.common.model_utils import (
    read_training_bundle,
    write_encoder_artifact,
    write_head_artifact,
)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bundle", default="artifacts/secure_inference/risk_bundle.json")
    parser.add_argument("--encoder-out", default="artifacts/secure_inference/risk_encoder.json")
    parser.add_argument("--head-out", default="artifacts/secure_inference/risk_head.bin")
    args = parser.parse_args()

    bundle = read_training_bundle(args.bundle)
    write_encoder_artifact(bundle.encoder, args.encoder_out)
    write_head_artifact(bundle.head, args.head_out)
    print(f"wrote {args.encoder_out}")
    print(f"wrote {args.head_out}")


if __name__ == "__main__":
    main()
