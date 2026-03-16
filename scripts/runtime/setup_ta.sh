#!/bin/bash
# setup_ta.sh — Initialize TA secure storage directory with root key material.
#
# Creates secure_storage/ with:
#   - root_key: 32-byte device-local root secret used for key derivation
#   - attest_private.pem: Ed25519 private key used to sign local quotes
#   - rules.json: local copy of secure_engine/rules.json
#   - provisioned secure inference artifacts
# Also provisions verifier/attest_public.pem so the backend can verify
# the runtime quote without sharing private trust material.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")"

# shellcheck source=scripts/runtime/env_helpers.sh
. "$SCRIPT_DIR/env_helpers.sh"

STORAGE_DIR="$(
    normalize_nonblank "${1:-}" "$PROJECT_ROOT/secure_engine/secure_storage"
)"
VERIFIER_DIR="$(
    normalize_nonblank "${TA_VERIFIER_DIR:-}" "$PROJECT_ROOT/secure_engine/verifier"
)"
VERIFIER_KEY_PATH="$VERIFIER_DIR/attest_public.pem"
RULES_SRC="$PROJECT_ROOT/secure_engine/rules.json"
MODEL_SRC="$PROJECT_ROOT/artifacts/secure_inference/risk_head.bin"
ENCODER_SRC="$PROJECT_ROOT/artifacts/secure_inference/risk_encoder.json"
MODEL_DIR="$STORAGE_DIR/models"
MODEL_DST="$MODEL_DIR/risk_head.bin"
ENCODER_DST="$MODEL_DIR/risk_encoder.json"
ROOT_KEY_PATH="$STORAGE_DIR/root_key"
ATTEST_PRIV_PATH="$STORAGE_DIR/attest_private.pem"
RUNTIME_STATE_PATH="$STORAGE_DIR/runtime_state.sealed"
RUNTIME_WITNESS_PATH="$VERIFIER_DIR/runtime_state_witness.jsonl"
LEGACY_ATTEST_KEY_PATH="$STORAGE_DIR/attest_key"
LEGACY_AUDIT_KEY_PATH="$STORAGE_DIR/audit_key"
LEGACY_VERIFIER_KEY_PATH="$VERIFIER_DIR/attest_key.bin"

echo "=== Setting up TA Secure Storage ==="
echo "Storage directory: $STORAGE_DIR"

mkdir -p "$STORAGE_DIR"
chmod 700 "$STORAGE_DIR"
mkdir -p "$VERIFIER_DIR"
chmod 700 "$VERIFIER_DIR"
mkdir -p "$MODEL_DIR"
chmod 700 "$MODEL_DIR"

if [ ! -f "$ROOT_KEY_PATH" ]; then
    dd if=/dev/urandom of="$ROOT_KEY_PATH" bs=32 count=1 2>/dev/null
    chmod 600 "$ROOT_KEY_PATH"
    echo "  Generated: root_key (32 bytes)"
else
    echo "  Exists: root_key (skipped)"
fi

if [ ! -f "$ATTEST_PRIV_PATH" ]; then
    openssl genpkey -algorithm Ed25519 -out "$ATTEST_PRIV_PATH" >/dev/null 2>&1
    chmod 600 "$ATTEST_PRIV_PATH"
    echo "  Generated: attest_private.pem (Ed25519)"
else
    echo "  Exists: attest_private.pem (skipped)"
fi

openssl pkey -in "$ATTEST_PRIV_PATH" -pubout -out "$VERIFIER_KEY_PATH" >/dev/null 2>&1
chmod 600 "$VERIFIER_KEY_PATH"
echo "  Synced: verifier/attest_public.pem"

rm -f "$RUNTIME_STATE_PATH"
echo "  Reset: runtime_state.sealed"
rm -f "$RUNTIME_WITNESS_PATH"
echo "  Reset: verifier/runtime_state_witness.jsonl"

rm -f "$LEGACY_ATTEST_KEY_PATH" "$LEGACY_AUDIT_KEY_PATH" "$LEGACY_VERIFIER_KEY_PATH"
echo "  Removed: legacy shared-secret attestation material"

if [ -f "$RULES_SRC" ]; then
    cp "$RULES_SRC" "$STORAGE_DIR/rules.json"
    chmod 600 "$STORAGE_DIR/rules.json"
    echo "  Copied: rules.json"
else
    echo "  Warning: $RULES_SRC not found"
fi

if [ -f "$MODEL_SRC" ]; then
    cp "$MODEL_SRC" "$MODEL_DST"
    chmod 600 "$MODEL_DST"
    echo "  Provisioned: models/risk_head.bin"
else
    echo "  Warning: $MODEL_SRC not found"
fi

if [ -f "$ENCODER_SRC" ]; then
    cp "$ENCODER_SRC" "$ENCODER_DST"
    chmod 600 "$ENCODER_DST"
    echo "  Provisioned: models/risk_encoder.json"
else
    echo "  Warning: $ENCODER_SRC not found"
fi

echo ""
echo "=== Secure Storage Ready ==="
echo "Contents:"
ls -la "$STORAGE_DIR/"
echo ""
echo "Verifier material:"
ls -la "$VERIFIER_DIR/"
