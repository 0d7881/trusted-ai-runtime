#!/usr/bin/env bash
# validate_control_plane.sh — Validate the runtime control-plane flow.
#
# Usage:
#   bash scripts/validation/validate_control_plane.sh [--dry-run] [--quiet] [--stub-ollama]
#
# --dry-run  Skip the final LLM-backed replay step.
# --quiet    Suppress narrative output.
# --stub-ollama  Run replay against a deterministic local Ollama-compatible stub.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")"

cd "$PROJECT_ROOT"
CONFIRMATION_AUTH_TOKEN="${CONFIRMATION_AUTH_TOKEN:-${CONFIRMATION_API_AUTH_TOKEN:-trusted-ai-runtime-local}}"
CASE_FILE="${CASE_FILE:-sample_data/action_cases/canonical_high_risk_action_approval.json}"
DRY_RUN=false
QUIET=false
ENSURE_RUNTIME=false
STUB_OLLAMA=false
PASSED=0
FAILED=0
STARTED_TA=false
STARTED_BACKEND=false
STARTED_OLLAMA_STUB=false
BACKEND_PID=""
BACKEND_LOGFILE=""
BASE_URL=""

SESSION_ID=""
CAPABILITY=""
ACTION_DIGEST=""
ACTION_SUMMARY=""
DISPLAY_HASH=""
APPROVAL_GENERATION=""
RUNTIME_BINDING_HASH=""
runtime_binding_hash=""
EXPECTED_CHALLENGE_PROTECTED_COMPONENTS=""
CONFIRMATION_TOKEN=""
CONFIRMATION_ATTESTATION_STATE=""
CONFIRMATION_MEASUREMENT=""
CONFIRMATION_EVIDENCE_TYPE=""
secure_generation=""
encoder_measurement=""
head_measurement=""
encoder_load_epoch=""
head_load_epoch=""

for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=true ;;
        --quiet) QUIET=true ;;
        --ensure-runtime) ENSURE_RUNTIME=true ;;
        --stub-ollama) STUB_OLLAMA=true ;;
    esac
done

# shellcheck source=scripts/validation/runtime_helpers.sh
. "$SCRIPT_DIR/runtime_helpers.sh"
# shellcheck source=scripts/validation/lib/control_plane_assert.sh
. "$SCRIPT_DIR/lib/control_plane_assert.sh"
# shellcheck source=scripts/validation/lib/control_plane_case.sh
. "$SCRIPT_DIR/lib/control_plane_case.sh"
# shellcheck source=scripts/validation/lib/control_plane_runtime_steps.sh
. "$SCRIPT_DIR/lib/control_plane_runtime_steps.sh"
# shellcheck source=scripts/validation/lib/control_plane_confirmation_steps.sh
. "$SCRIPT_DIR/lib/control_plane_confirmation_steps.sh"
# shellcheck source=scripts/validation/lib/control_plane_replay_steps.sh
. "$SCRIPT_DIR/lib/control_plane_replay_steps.sh"

BASE_URL="$(normalize_nonblank "${BACKEND_URL:-}" "http://127.0.0.1:8000")"
BACKEND_LOGFILE="$(normalize_nonblank "${VALIDATION_BACKEND_LOGFILE:-}" "logs/validate_backend.log")"

print_summary() {
    echo ""
    echo "=== Control-Plane Validation Summary ==="
    echo "  Passed: $PASSED"
    echo "  Failed: $FAILED"
    if [ "$DRY_RUN" = true ]; then
        echo "  Mode:   dry-run"
    fi
}

trap validation_runtime_cleanup EXIT

load_control_plane_case

if ! control_plane_prepare_runtime; then
    print_summary
    exit 1
fi

control_plane_step_preflight
control_plane_step_attestation
control_plane_step_measurement_log
control_plane_step_component_status
control_plane_step_injection_rejection
control_plane_step_confirmation_required
control_plane_step_challenge
control_plane_step_approval
control_plane_step_replay

print_summary
if [ "$FAILED" -gt 0 ]; then
    exit 1
fi
exit 0
