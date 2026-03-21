#!/usr/bin/env bash
# validate_execution_evidence.sh — Validate prompt/raw-vector execution evidence against the TA runtime.
#
# Usage:
#   bash scripts/validation/validate_execution_evidence.sh [--quiet] [--ensure-runtime]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")"

cd "$PROJECT_ROOT"

QUIET=false
ENSURE_RUNTIME=false
STARTED_TA=false
PYTHON_BIN=""

for arg in "$@"; do
    case "$arg" in
        --quiet) QUIET=true ;;
        --ensure-runtime) ENSURE_RUNTIME=true ;;
    esac
done

# shellcheck source=scripts/validation/runtime_helpers.sh
. "$SCRIPT_DIR/runtime_helpers.sh"
# shellcheck source=scripts/validation/lib/validator_output.sh
. "$SCRIPT_DIR/lib/validator_output.sh"

narrate() {
    validation_narrate "$QUIET" "$1"
}

pass() {
    validation_pass "$QUIET" "$1"
}

fail() {
    validation_fail "$1"
}

SOCKET_PATH="$(validation_socket_path)"
if ! PYTHON_BIN="$(validation_python_bin)"; then
    fail "Python interpreter not found for execution-evidence validation"
    exit 1
fi

trap validation_runtime_cleanup EXIT

if ! validation_ta_ready; then
    if [ "$ENSURE_RUNTIME" != true ]; then
        fail "Mock TA is not running; rerun with --ensure-runtime or start it manually"
        exit 1
    fi
    narrate "Step 0: Runtime auto-bring-up"
    bash scripts/runtime/manage_ta.sh start >/dev/null
    STARTED_TA=true
    pass "mock TA auto-started"
fi

if ! validation_ta_ready; then
    fail "Mock TA is not ready on $SOCKET_PATH"
    exit 1
fi

narrate "Step 1: Prompt and raw-vector execution evidence"

PYTHON_ARGS=(--socket-path "$SOCKET_PATH")
if [ "$QUIET" = true ]; then
    PYTHON_ARGS+=(--quiet)
fi

"$PYTHON_BIN" scripts/validation/validate_execution_evidence.py "${PYTHON_ARGS[@]}"
pass "prompt inventory invariance and raw-vector execution evidence contracts"
