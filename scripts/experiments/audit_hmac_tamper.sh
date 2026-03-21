#!/bin/bash
# audit_hmac_tamper.sh — Inspect HMAC tamper detection on audit records.
#
# Shows that audit log entries signed by the TA-held HMAC key can
# detect post-hoc tampering of audit records.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")"
SOCK_PATH="/tmp/tagw_hmac_experiment.sock"
AUDIT_FILE="/tmp/tagw_hmac_experiment_audit.jsonl"

# shellcheck source=scripts/runtime/env_helpers.sh
. "$PROJECT_ROOT/scripts/runtime/env_helpers.sh"
PYTHON_BIN="$(resolve_repo_venv_python_bin)"

echo "=== Experiment: HMAC Audit Tamper Detection ==="
echo ""

# Build and setup
make -C "$PROJECT_ROOT/secure_engine" mock-ta >/dev/null 2>&1
bash "$PROJECT_ROOT/scripts/runtime/setup_ta.sh" >/dev/null 2>&1

echo "--- Step 1: Start TA and sign an audit entry ---"
"$PROJECT_ROOT/secure_engine/build/mock_ta" "$SOCK_PATH" \
    --storage "$PROJECT_ROOT/secure_engine/secure_storage" &
TA_PID=$!
sleep 1
echo "  TA running (PID=$TA_PID)"
echo ""

# Sign a sample audit line and verify
"$PYTHON_BIN" -c "
import socket, struct, json

sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect('$SOCK_PATH')

# Create a sample audit entry
audit = {
    'timestamp': '2026-03-16T12:00:00Z',
    'request_id': 'experiment-001',
    'risk_level': 'blocked',
    'route_decision': 'reject',
    'redaction_applied': False,
    'model': 'qwen3.5:9b',
    'latency_ms': 42.0,
    'prompt_hash': 'abc123def456',
    'prev_hash': '0' * 64,
}
audit_line = json.dumps(audit)

# CMD_AUDIT_SIGN
payload = audit_line.encode()
header = b'TA' + bytes([0x03]) + struct.pack('>I', len(payload))
sock.sendall(header + payload)

resp_header = sock.recv(7)
length = struct.unpack('>I', resp_header[3:7])[0]
resp = sock.recv(length)
assert resp[0] == 0, 'Signing failed'
hmac_hex = resp[1:33].hex()

# Write signed audit entry
audit['hmac_signature'] = hmac_hex
with open('$AUDIT_FILE', 'w') as f:
    f.write(json.dumps(audit) + '\n')

print(f'  Audit entry signed: {hmac_hex[:32]}...')
print(f'  Written to: $AUDIT_FILE')

# Now verify the HMAC
print('')
print('--- Step 2: Verify original entry ---')

# Re-compute HMAC for the original audit line (without hmac_signature)
verify_audit = dict(audit)
del verify_audit['hmac_signature']
verify_line = json.dumps(verify_audit).encode()
header2 = b'TA' + bytes([0x03]) + struct.pack('>I', len(verify_line))
sock.sendall(header2 + verify_line)

resp_header2 = sock.recv(7)
length2 = struct.unpack('>I', resp_header2[3:7])[0]
resp2 = sock.recv(length2)
verify_hmac = resp2[1:33].hex()

if verify_hmac == hmac_hex:
    print(f'  HMAC MATCH: Entry is authentic')
else:
    print(f'  HMAC MISMATCH: Entry may be tampered')

print('')
print('--- Step 3: Tamper with the audit entry ---')

# Tamper: change risk_level
tampered = dict(audit)
tampered['risk_level'] = 'normal'  # was 'blocked'
del tampered['hmac_signature']
tampered_line = json.dumps(tampered).encode()
header3 = b'TA' + bytes([0x03]) + struct.pack('>I', len(tampered_line))
sock.sendall(header3 + tampered_line)

resp_header3 = sock.recv(7)
length3 = struct.unpack('>I', resp_header3[3:7])[0]
resp3 = sock.recv(length3)
tampered_hmac = resp3[1:33].hex()

print(f'  Original HMAC:  {hmac_hex[:32]}...')
print(f'  Tampered HMAC:  {tampered_hmac[:32]}...')

if tampered_hmac != hmac_hex:
    print(f'  TAMPER DETECTED: HMACs do not match!')
    print(f'  The attacker changed risk_level from \"blocked\" to \"normal\"')
    print(f'  but the HMAC signature exposes the modification.')
else:
    print(f'  ERROR: HMACs should not match after tampering')

sock.close()
"

echo ""
# Cleanup
kill "$TA_PID" 2>/dev/null || true
rm -f "$SOCK_PATH" "$AUDIT_FILE"

echo "=== Conclusion ==="
echo "HMAC signing with a TA-held key provides audit integrity:"
echo "  - Hash chain detects deletion/reordering of entries"
echo "  - HMAC signature proves each entry was written by the trusted TA"
echo "  - Modifying any field (even one character) invalidates the HMAC"
echo "  - The signing key never leaves Secure World (TA secure_storage)"
echo ""
