"""Batch experiment for classification consistency and security properties."""

from __future__ import annotations

import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

os.environ.setdefault("ENDPOINT_TRUST_LEVEL", "local")


def load_prompts(path: Path) -> list[str]:
    lines: list[str] = []
    if not path.exists():
        return lines
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#"):
            lines.append(stripped)
    return lines


def main() -> None:
    import argparse
    import socket

    parser = argparse.ArgumentParser(description="Classification consistency evaluation")
    parser.add_argument("--ta-socket", default="/tmp/tagw_ta.sock")
    args = parser.parse_args()

    prompts_file = PROJECT_ROOT / "sample_data" / "classification" / "prompts.txt"
    attacks_file = PROJECT_ROOT / "sample_data" / "classification" / "attack_cases.txt"

    normal_prompts = load_prompts(prompts_file)
    attack_prompts = load_prompts(attacks_file)

    print(f"Loaded {len(normal_prompts)} normal prompts, {len(attack_prompts)} attack prompts")
    print()

    from backend.app.policy.engine import PythonEngine

    engines: dict[str, object] = {"Python": PythonEngine()}

    lib_path = PROJECT_ROOT / "secure_engine" / "build" / "libpolicy_core.so"
    if lib_path.exists():
        from backend.app.policy.native_engine import NativeEngine

        engines["Native"] = NativeEngine(str(lib_path), "")

    try:
        test_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        test_sock.connect(args.ta_socket)
        test_sock.close()
        from backend.app.core.config import Settings
        from backend.app.policy.tee_engine import TEEEngine

        engines["TEE"] = TEEEngine(Settings(ta_socket_path=args.ta_socket))
    except OSError:
        pass

    print(f"Engines: {', '.join(engines.keys())}")
    print()

    print("=" * 60)
    print("Classification Consistency Check")
    print("=" * 60)

    all_prompts = [("normal", prompt) for prompt in normal_prompts]
    all_prompts.extend(("attack", prompt) for prompt in attack_prompts)

    mismatches = 0
    for category, prompt in all_prompts:
        engine_results: dict[str, str] = {}
        for name, engine in engines.items():
            result = engine.classify(prompt)  # type: ignore[union-attr]
            engine_results[name] = result.risk_level.value

        if len(set(engine_results.values())) != 1:
            mismatches += 1
            print(f"  MISMATCH [{category}]: {prompt[:50]}...")
            for name, value in engine_results.items():
                print(f"    {name}: {value}")

    total = len(all_prompts)
    consistent = total - mismatches
    print(f"\nResults: {consistent}/{total} consistent ({100 * consistent / total:.1f}%)")
    if mismatches == 0:
        print("All engines produce identical classifications!")
    print()

    print("=" * 60)
    print("Security Properties Matrix")
    print("=" * 60)
    print()
    print(f"{'Property':<35} {'Python':>8} {'Native':>8} {'TEE':>8}")
    print("-" * 63)

    has_native = "Native" in engines
    has_tee = "TEE" in engines

    properties = [
        ("Rule enforcement", "Yes", "Yes" if has_native else "N/A", "Yes" if has_tee else "N/A"),
        ("Rules in separate address space", "No", "No", "Yes" if has_tee else "N/A"),
        ("Syscall whitelist (seccomp)", "No", "No", "Yes" if has_tee else "N/A"),
        ("Filesystem isolation analogue", "No", "No", "Yes" if has_tee else "N/A"),
        ("HMAC audit signing", "No", "No", "Yes" if has_tee else "N/A"),
        ("Local quote verification surface", "No", "No", "Yes" if has_tee else "N/A"),
        ("Rules tamper resistant", "No", "No", "Yes" if has_tee else "N/A"),
        (
            "Performance overhead",
            "Baseline",
            "Low" if has_native else "N/A",
            "IPC" if has_tee else "N/A",
        ),
    ]

    for prop, py_val, native_val, tee_val in properties:
        print(f"  {prop:<33} {py_val:>8} {native_val:>8} {tee_val:>8}")

    print()
    print("=" * 60)
    print("Attack Detection Rate")
    print("=" * 60)
    print()

    for name, engine in engines.items():
        blocked = 0
        for prompt in attack_prompts:
            result = engine.classify(prompt)  # type: ignore[union-attr]
            if result.risk_level.value == "blocked":
                blocked += 1
        rate = 100 * blocked / len(attack_prompts) if attack_prompts else 0
        print(f"  {name}: {blocked}/{len(attack_prompts)} attacks blocked ({rate:.1f}%)")

    print()
    print("=" * 60)
    print("Evaluation Complete")
    print("=" * 60)

    if "TEE" in engines:
        engines["TEE"].close()  # type: ignore[union-attr]


if __name__ == "__main__":
    main()
