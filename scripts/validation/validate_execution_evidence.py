#!/usr/bin/env python3
"""Validate prompt/raw-vector execution-evidence contracts against the live TA runtime."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.core.execution_binding import (  # noqa: E402
    ExecutionBinding,
    ExecutionInputOrigin,
    ExecutionMode,
    build_execution_binding_digest,
)
from backend.app.policy.engine import (  # noqa: E402
    MeasurementChain,
    SecureInferenceDecision,
    SecureInferenceStatus,
)
from backend.app.policy.tee_runtime.evidence import get_measurement_log  # noqa: E402
from backend.app.policy.tee_runtime.inference import (  # noqa: E402
    infer_risk_from_prompt,
    infer_risk_from_raw_vector,
    refresh_secure_inference_status,
)
from backend.app.policy.tee_runtime.transport import TASocketClient  # noqa: E402


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def _execution_binding_from_status(
    status: SecureInferenceStatus,
    *,
    mode: ExecutionMode,
    path_name: str,
) -> ExecutionBinding:
    _expect(
        status.generation is not None,
        f"{path_name} runtime generation is missing",
    )
    _expect(
        status.execution_binding_hash is not None,
        f"{path_name} execution binding runtime hash is missing",
    )
    _expect(
        status.encoder_measurement is not None,
        f"{path_name} encoder measurement is missing",
    )
    _expect(
        status.head_measurement is not None,
        f"{path_name} head measurement is missing",
    )
    _expect(
        status.encoder_load_epoch is not None,
        f"{path_name} encoder load epoch is missing",
    )
    _expect(
        status.head_load_epoch is not None,
        f"{path_name} head load epoch is missing",
    )
    return ExecutionBinding(
        mode=mode,
        runtime_generation=status.generation,
        runtime_binding_hash=status.execution_binding_hash,
        encoder_measurement=status.encoder_measurement,
        head_measurement=status.head_measurement,
        encoder_load_epoch=status.encoder_load_epoch,
        head_load_epoch=status.head_load_epoch,
    )


def _snapshot_runtime_inventory(
    client: TASocketClient,
) -> tuple[SecureInferenceStatus, MeasurementChain]:
    supported, status = refresh_secure_inference_status(client)
    _expect(supported, "secure inference protocol is unavailable in the active TA runtime")
    return status, get_measurement_log(client)


def _assert_runtime_inventory_stable(
    before_status: SecureInferenceStatus,
    before_log: MeasurementChain,
    after_status: SecureInferenceStatus,
    after_log: MeasurementChain,
    *,
    path_name: str,
) -> None:
    _expect(
        before_log == after_log,
        f"measurement log changed after {path_name}",
    )
    _expect(
        before_status.binding_hash == after_status.binding_hash,
        f"runtime binding hash changed after {path_name}",
    )
    _expect(
        before_status.execution_binding_hash == after_status.execution_binding_hash,
        f"execution binding runtime hash changed after {path_name}",
    )
    _expect(
        before_status.generation == after_status.generation,
        f"runtime generation changed after {path_name}",
    )
    _expect(
        before_status.encoder_measurement == after_status.encoder_measurement,
        f"encoder measurement changed after {path_name}",
    )
    _expect(
        before_status.head_measurement == after_status.head_measurement,
        f"head measurement changed after {path_name}",
    )
    _expect(
        before_status.encoder_load_epoch == after_status.encoder_load_epoch,
        f"encoder load epoch changed after {path_name}",
    )
    _expect(
        before_status.head_load_epoch == after_status.head_load_epoch,
        f"head load epoch changed after {path_name}",
    )


def _assert_prompt_execution_evidence(
    decision: SecureInferenceDecision,
    status: SecureInferenceStatus,
) -> None:
    _expect(
        decision.execution_input_origin == ExecutionInputOrigin.PROMPT,
        "prompt inference returned a non-prompt execution input origin",
    )
    _expect(
        decision.execution_binding is not None,
        "prompt inference is missing canonical execution binding",
    )
    _expect(
        decision.execution_proof is not None,
        "prompt inference did not return execution proof",
    )
    expected_binding = _execution_binding_from_status(
        status,
        mode=ExecutionMode.PROMPT_INFERENCE,
        path_name="prompt inference",
    )
    _expect(
        decision.execution_binding == expected_binding,
        "prompt inference execution binding does not match live execution inventory",
    )
    _expect(
        decision.execution_binding_digest == build_execution_binding_digest(expected_binding),
        "prompt execution binding digest does not match canonical prompt binding",
    )
    _expect(
        decision.buffer_epoch is None,
        "prompt inference unexpectedly reported a buffer epoch",
    )


def _assert_raw_vector_execution_evidence(
    decision: SecureInferenceDecision,
    status: SecureInferenceStatus,
) -> str:
    _expect(
        decision.execution_input_origin == ExecutionInputOrigin.RAW_VECTOR,
        "raw-vector inference returned a non-raw-vector execution input origin",
    )
    _expect(
        decision.execution_binding is not None,
        "raw-vector inference is missing canonical execution binding",
    )
    _expect(
        decision.execution_proof is None,
        "raw-vector validation unexpectedly returned execution proof",
    )
    expected_binding = _execution_binding_from_status(
        status,
        mode=ExecutionMode.RAW_VECTOR_INFERENCE,
        path_name="raw-vector inference",
    )
    expected_digest = build_execution_binding_digest(expected_binding)
    _expect(
        decision.execution_binding == expected_binding,
        "raw-vector execution binding does not match live runtime inventory",
    )
    _expect(
        decision.execution_binding_digest == expected_digest,
        "raw-vector execution binding digest does not match canonical raw_vector_inference binding",
    )
    _expect(
        decision.buffer_epoch is None,
        "raw-vector inference unexpectedly reported a buffer epoch",
    )
    return expected_digest


def _require_ready_runtime(client: TASocketClient) -> SecureInferenceStatus:
    supported, status = refresh_secure_inference_status(client)
    _expect(supported, "secure inference protocol is unavailable in the active TA runtime")
    _expect(status.ready, status.message or "secure inference runtime is not ready")
    _expect(status.binding_hash is not None, "secure runtime binding hash is missing")
    _expect(status.encoder_measurement is not None, "encoder measurement is missing")
    _expect(status.head_measurement is not None, "head measurement is missing")
    _expect(status.generation is not None, "secure runtime generation is missing")
    _expect(status.feature_dim is not None, "secure runtime feature dimension is missing")
    _expect(status.encoder_load_epoch is not None, "encoder load epoch is missing")
    _expect(status.head_load_epoch is not None, "head load epoch is missing")
    _expect(
        status.execution_binding_hash is not None,
        "execution binding runtime hash is missing",
    )
    return status


def _assert_runtime_still_ready(status: SecureInferenceStatus, *, path_name: str) -> None:
    _expect(
        status.ready,
        status.message or f"secure inference runtime is not ready after {path_name}",
    )


def _run_prompt_path_validation(
    client: TASocketClient,
    *,
    threshold: float,
) -> tuple[SecureInferenceDecision, SecureInferenceStatus]:
    prompt_status_before, prompt_log_before = _snapshot_runtime_inventory(client)
    prompt_decision = infer_risk_from_prompt(
        client,
        "salary review",
        threshold,
        include_execution_proof=True,
    )
    prompt_status_after, prompt_log_after = _snapshot_runtime_inventory(client)
    _assert_runtime_still_ready(prompt_status_after, path_name="prompt path")
    _assert_runtime_inventory_stable(
        prompt_status_before,
        prompt_log_before,
        prompt_status_after,
        prompt_log_after,
        path_name="prompt inference",
    )
    _assert_prompt_execution_evidence(prompt_decision, prompt_status_after)
    _expect(
        prompt_status_after.feature_dim is not None,
        "secure inference runtime feature dimension is missing after prompt path",
    )
    return prompt_decision, prompt_status_after


def _resolve_raw_vector_features(
    configured_features: list[float] | None,
    *,
    feature_dim: int,
) -> tuple[float, ...]:
    features = (
        tuple(configured_features)
        if configured_features is not None
        else tuple((index + 1) / 10.0 for index in range(feature_dim))
    )
    _expect(
        len(features) == feature_dim,
        "raw-vector validation feature count does not match live runtime feature dimension",
    )
    return features


def _run_raw_vector_path_validation(
    client: TASocketClient,
    *,
    features: tuple[float, ...],
    threshold: float,
) -> tuple[SecureInferenceDecision, str]:
    raw_status_before, raw_log_before = _snapshot_runtime_inventory(client)
    decision = infer_risk_from_raw_vector(
        client,
        features,
        threshold,
    )
    raw_status_after, raw_log_after = _snapshot_runtime_inventory(client)
    _assert_runtime_still_ready(raw_status_after, path_name="raw-vector path")
    _assert_runtime_inventory_stable(
        raw_status_before,
        raw_log_before,
        raw_status_after,
        raw_log_after,
        path_name="raw-vector inference",
    )
    expected_digest = _assert_raw_vector_execution_evidence(decision, raw_status_after)
    return decision, expected_digest


def _print_validation_summary(
    prompt_decision: SecureInferenceDecision,
    raw_vector_decision: SecureInferenceDecision,
    *,
    raw_vector_digest: str,
) -> None:
    prompt_binding = prompt_decision.execution_binding
    raw_binding = raw_vector_decision.execution_binding
    _expect(prompt_binding is not None, "prompt inference is missing execution binding")
    _expect(raw_binding is not None, "raw-vector inference is missing execution binding")
    sys.stdout.write("prompt execution inventory invariance: PASS\n")
    sys.stdout.write(f"  mode={prompt_binding.mode.value}\n")
    sys.stdout.write(f"  input_origin={prompt_binding.input_origin.value}\n")
    sys.stdout.write(f"  protected_components={list(prompt_binding.protected_components or ())}\n")
    sys.stdout.write(f"  execution_binding_digest={prompt_decision.execution_binding_digest}\n")
    sys.stdout.write("raw-vector execution evidence: PASS\n")
    sys.stdout.write(f"  mode={raw_binding.mode.value}\n")
    sys.stdout.write(f"  input_origin={raw_binding.input_origin.value}\n")
    sys.stdout.write(f"  protected_components={list(raw_binding.protected_components or ())}\n")
    sys.stdout.write(f"  execution_binding_digest={raw_vector_digest}\n")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket-path", default="/tmp/tagw_ta.sock")  # noqa: S108
    parser.add_argument("--timeout-seconds", type=float, default=5.0)
    parser.add_argument("--threshold", type=float, default=0.65)
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--features", nargs="+", type=float)
    args = parser.parse_args()

    client = TASocketClient(args.socket_path, args.timeout_seconds)
    try:
        status = _require_ready_runtime(client)
        prompt_decision, prompt_status = _run_prompt_path_validation(
            client,
            threshold=args.threshold,
        )
        _expect(
            status.feature_dim == prompt_status.feature_dim,
            "secure runtime feature dimension drifted during prompt path validation",
        )
        features = _resolve_raw_vector_features(
            args.features,
            feature_dim=prompt_status.feature_dim,
        )
        raw_vector_decision, raw_vector_digest = _run_raw_vector_path_validation(
            client,
            features=features,
            threshold=args.threshold,
        )

        if not args.quiet:
            _print_validation_summary(
                prompt_decision,
                raw_vector_decision,
                raw_vector_digest=raw_vector_digest,
            )
        return 0
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
