#!/usr/bin/env bash
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")"

# shellcheck source=scripts/runtime/env_helpers.sh
. "$SCRIPT_DIR/env_helpers.sh"

cd "$PROJECT_ROOT" || exit 1

BACKEND_URL="$(normalize_nonblank "${BACKEND_URL:-}" "http://127.0.0.1:8000")"

# ── Mock TA ──────────────────────────────────────────────

ta_status="$(bash scripts/runtime/manage_ta.sh status 2>/dev/null)" && ta_ok=true || ta_ok=false
if [ -z "$ta_status" ]; then
    ta_status="STATUS CHECK FAILED"
fi

# ── Backend ──────────────────────────────────────────────

curl -sf "${BACKEND_URL}/health" >/dev/null 2>&1 && backend_ok=true || backend_ok=false

# ── Attestation ──────────────────────────────────────────

engine="n/a"
attest_state="n/a"
secure_inf="n/a"

if [ "$backend_ok" = true ]; then
    attest_json="$(curl -sf "${BACKEND_URL}/api/attestation" 2>/dev/null)" || attest_json=""
    if [ -n "$attest_json" ] && command -v jq >/dev/null 2>&1; then
        engine="$(echo "$attest_json" | jq -r '.engine // "n/a"')"
        attest_state="$(echo "$attest_json" | jq -r '.attestation_state // "n/a"')"
        secure_inf="$(echo "$attest_json" | jq -r '.secure_runtime.ready // "n/a"')"
    fi
fi

# ── Output ───────────────────────────────────────────────

echo "=== Trusted AI Runtime Status ==="
echo "  Mock TA:      $ta_status"

if [ "$backend_ok" = true ]; then
    echo "  Backend:      UP (${BACKEND_URL})"
else
    echo "  Backend:      DOWN"
fi

echo "  Engine:       $engine"
echo "  Attestation:  $attest_state"
echo "  Secure Inf:   $secure_inf"

# ── Exit code ────────────────────────────────────────────

if [ "$ta_ok" = true ] && [ "$backend_ok" = true ]; then
    exit 0
else
    exit 1
fi
