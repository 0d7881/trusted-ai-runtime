#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")"

# shellcheck source=scripts/runtime/env_helpers.sh
. "$PROJECT_ROOT/scripts/runtime/env_helpers.sh"

cd "$PROJECT_ROOT"

if ! PYTHON_BIN="$(resolve_repo_venv_python_bin)"; then
    exit 1
fi

unset BACKEND_PYTHON_BIN
unset VENV_PY

if [ -n "${PROOF_PATH_GATE_RUNTIME_DIR:-}" ]; then
    export ISOLATED_VALIDATION_RUNTIME_DIR="${PROOF_PATH_GATE_RUNTIME_DIR}"
fi
if [ -n "${PROOF_PATH_GATE_BACKEND_PORT:-}" ]; then
    export ISOLATED_VALIDATION_BACKEND_PORT="${PROOF_PATH_GATE_BACKEND_PORT}"
fi
if [ -n "${PROOF_PATH_GATE_OLLAMA_STUB_PORT:-}" ]; then
    export ISOLATED_VALIDATION_OLLAMA_STUB_PORT="${PROOF_PATH_GATE_OLLAMA_STUB_PORT}"
fi

echo "=== Proof-Path Contracts ==="
"$PYTHON_BIN" scripts/validation/check_proof_path_contracts.py

echo "=== Proof-Path Tests ==="
"$PYTHON_BIN" -m pytest \
    backend/tests/test_action_cases.py \
    backend/tests/test_api.py \
    backend/tests/test_chat_audit.py \
    backend/tests/test_confirmation.py \
    backend/tests/test_internal_confirmation_lineage.py \
    backend/tests/test_pipeline_orchestration.py \
    backend/tests/test_proof_surface_invariants.py \
    backend/tests/test_runtime_status.py \
    backend/tests/test_secure_inference.py \
    backend/tests/tee_engine \
    backend/tests/test_validation_hooks.py -v

echo "=== Canonical Control Plane (Live Replay) ==="
bash scripts/validation/run_isolated_validation.sh \
    bash scripts/validation/validate_control_plane.sh --ensure-runtime --stub-ollama

echo "=== Long Structured Intent (Dry Run) ==="
CASE_FILE=sample_data/action_cases/long_structured_intent_approval.json \
    bash scripts/validation/run_isolated_validation.sh \
    bash scripts/validation/validate_control_plane.sh --dry-run --ensure-runtime

echo "=== Execution Evidence ==="
bash scripts/validation/run_isolated_validation.sh \
    bash scripts/validation/validate_execution_evidence.sh --ensure-runtime

echo "=== Shared-Buffer Lineage ==="
bash scripts/validation/run_isolated_validation.sh \
    bash scripts/validation/validate_shared_buffer_lineage.sh --ensure-runtime

echo "=== Proof-path checks passed ==="
