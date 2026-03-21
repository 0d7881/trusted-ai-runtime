#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")"

# shellcheck source=scripts/runtime/env_helpers.sh
. "$PROJECT_ROOT/scripts/runtime/env_helpers.sh"

cd "$PROJECT_ROOT"

if [ "$#" -eq 0 ]; then
    echo "Usage: $0 <command> [args...]" >&2
    exit 1
fi

if ! PYTHON_BIN="$(resolve_repo_venv_python_bin)"; then
    exit 1
fi

choose_port() {
    "$PYTHON_BIN" - <<'PY'
import socket

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
}

runtime_dir="$(trim_env_value "${ISOLATED_VALIDATION_RUNTIME_DIR:-}")"
cleanup_runtime_dir=false
if [ -z "$runtime_dir" ]; then
    runtime_dir="$(mktemp -d /tmp/trusted-ai-runtime-validate.XXXXXX)"
    cleanup_runtime_dir=true
fi

cleanup() {
    if [ "$cleanup_runtime_dir" = true ]; then
        rm -rf "$runtime_dir"
    fi
}

trap cleanup EXIT

backend_port="$(normalize_nonblank "${ISOLATED_VALIDATION_BACKEND_PORT:-}" "$(choose_port)")"
ollama_port="$(
    normalize_nonblank "${ISOLATED_VALIDATION_OLLAMA_STUB_PORT:-}" "$(choose_port)"
)"
if [ "$backend_port" = "$ollama_port" ]; then
    ollama_port="$(choose_port)"
fi

unset BACKEND_PYTHON_BIN
unset VENV_PY
export BACKEND_URL="http://127.0.0.1:${backend_port}"
export TA_BINARY="./secure_engine/build/mock_ta"
export TA_SOCKET_PATH="/tmp/tagw_ta_validate_${backend_port}.sock"
export TA_PIDFILE="${runtime_dir}/mock_ta.pid"
export TA_LOGFILE="${runtime_dir}/mock_ta.log"
export TA_STORAGE_DIR="${runtime_dir}/secure_storage"
export TA_VERIFIER_DIR="${runtime_dir}/verifier"
export TA_ATTESTATION_PUBLIC_KEY_PATH="${TA_VERIFIER_DIR}/attest_public.pem"
export VALIDATION_BACKEND_LOGFILE="${runtime_dir}/backend.log"
export VALIDATION_OLLAMA_STUB_PORT="${ollama_port}"
export VALIDATION_OLLAMA_STUB_LOGFILE="${runtime_dir}/ollama_stub.log"

"$@"
