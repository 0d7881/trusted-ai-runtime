#!/usr/bin/env bash
# validate_threat_cases.sh — Validate threat-model negative cases against the live runtime.
#
# Usage:
#   bash scripts/validation/validate_threat_cases.sh [--quiet] [--ensure-runtime]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")"

cd "$PROJECT_ROOT"
CASE_FILE="${CASE_FILE:-sample_data/action_cases/canonical_high_risk_action_approval.json}"
QUIET=false
ENSURE_RUNTIME=false
STARTED_TA=false
STARTED_BACKEND=false
BACKEND_PID=""
BACKEND_LOGFILE=""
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

CONFIRMATION_API_AUTH_TOKEN="$(validation_confirmation_api_auth_token)"
export CONFIRMATION_API_AUTH_TOKEN

narrate() {
    validation_narrate "$QUIET" "$1"
}

pass() {
    validation_pass "$QUIET" "$1"
}

fail() {
    validation_fail "$1"
}

BASE_URL="$(normalize_nonblank "${BACKEND_URL:-}" "http://127.0.0.1:8000")"
BACKEND_LOGFILE="$(normalize_nonblank "${VALIDATION_BACKEND_LOGFILE:-}" "logs/validate_backend.log")"
if ! PYTHON_BIN="$(validation_python_bin)"; then
    fail "Python interpreter not found for threat-case validation"
    exit 1
fi

trap validation_runtime_cleanup EXIT

if ! validation_ensure_runtime; then
    fail "Runtime auto-bring-up failed"
    exit 1
fi

if ! validation_backend_healthy; then
    fail "Backend is not ready on $BASE_URL"
    exit 1
fi

narrate "Step 1: Threat-model negative cases"

PYTHON_ARGS=(
    --base-url "$BASE_URL"
    --confirmation-auth-token "$CONFIRMATION_API_AUTH_TOKEN"
    --case-file "$CASE_FILE"
)
if [ "$QUIET" = true ]; then
    PYTHON_ARGS+=(--quiet)
fi

"$PYTHON_BIN" scripts/validation/validate_threat_cases.py "${PYTHON_ARGS[@]}"
pass "threat-model negative cases"
