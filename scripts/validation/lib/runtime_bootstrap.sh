#!/usr/bin/env bash

validation_python_bin() {
    local python_bin

    if ! python_bin="$(resolve_repo_venv_python_bin)"; then
        return 1
    fi
    printf '%s' "$python_bin"
}

validation_find_free_port() {
    "$(validation_python_bin)" - <<'PY'
import socket

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
}

validation_start_ollama_stub() {
    local stub_port
    local stub_logfile
    local python_bin

    stub_port="${VALIDATION_OLLAMA_STUB_PORT:-$(validation_find_free_port)}"
    stub_logfile="${VALIDATION_OLLAMA_STUB_LOGFILE:-logs/validate_ollama_stub.log}"
    python_bin="$(validation_python_bin)"
    mkdir -p "$(dirname "$stub_logfile")"

    "$python_bin" scripts/validation/mock_ollama.py \
        --host 127.0.0.1 \
        --port "$stub_port" \
        >"$stub_logfile" 2>&1 &
    STUB_OLLAMA_PID=$!
    STARTED_OLLAMA_STUB=true
    export OLLAMA_BASE_URL="http://127.0.0.1:${stub_port}"

    if ! validation_wait_for_http_ready "${OLLAMA_BASE_URL}/api/tags"; then
        validation_show_ollama_stub_failure
        return 1
    fi

    validation_runtime_note "Ollama stub auto-started at ${OLLAMA_BASE_URL}"
}

validation_runtime_cleanup() {
    if [ "${STARTED_OLLAMA_STUB:-false}" = true ] && [ -n "${STUB_OLLAMA_PID:-}" ] && kill -0 "$STUB_OLLAMA_PID" 2>/dev/null; then
        kill "$STUB_OLLAMA_PID" 2>/dev/null || true
        validation_wait_for_pid_exit "$STUB_OLLAMA_PID" || true
    fi
    if [ "${STARTED_BACKEND:-false}" = true ] && [ -n "${BACKEND_PID:-}" ] && kill -0 "$BACKEND_PID" 2>/dev/null; then
        kill "$BACKEND_PID" 2>/dev/null || true
        if ! validation_wait_for_pid_exit "$BACKEND_PID"; then
            kill -9 "$BACKEND_PID" 2>/dev/null || true
            validation_wait_for_pid_exit "$BACKEND_PID" || true
        fi
    fi
    if [ "${STARTED_TA:-false}" = true ]; then
        bash scripts/runtime/manage_ta.sh stop true >/dev/null 2>&1 || true
    fi
}

validation_ensure_runtime() {
    local backend_hostport
    local backend_host
    local backend_port
    local probe_json
    local verifier_dir
    local public_key_path
    local socket_path

    if [ "${ENSURE_RUNTIME:-false}" != true ]; then
        return 0
    fi

    probe_json="$(validation_runtime_probe_json)"
    if validation_runtime_probe_ready "$probe_json"; then
        validation_runtime_note "Reusing existing canonical tee validation runtime"
        return 0
    fi
    if validation_backend_healthy && [ -n "$probe_json" ]; then
        if ! validation_runtime_probe_matches_canonical_profile "$probe_json"; then
            validation_show_runtime_probe_failure "$probe_json"
            return 1
        fi
        if validation_runtime_probe_has_terminal_blocker "$probe_json"; then
            validation_show_runtime_probe_failure "$probe_json"
            return 1
        fi
    fi

    if [ "${QUIET:-false}" = false ]; then
        echo ""
        echo "--- Step -1: Runtime auto-bring-up ---"
    fi

    if ! validation_ta_ready; then
        validation_runtime_note "Starting mock TA for canonical validation"
        bash scripts/runtime/manage_ta.sh start >/dev/null
        STARTED_TA=true
        validation_runtime_note "mock TA auto-started"
    fi

    probe_json="$(validation_runtime_probe_json)"
    if validation_runtime_probe_ready "$probe_json"; then
        return 0
    fi
    if validation_backend_healthy; then
        if [ -n "$probe_json" ] && ! validation_runtime_probe_matches_canonical_profile "$probe_json"; then
            validation_show_runtime_probe_failure "$probe_json"
            return 1
        fi
        if [ -n "$probe_json" ] && validation_runtime_probe_has_terminal_blocker "$probe_json"; then
            validation_show_runtime_probe_failure "$probe_json"
            return 1
        fi
        validation_runtime_note "Waiting for existing backend to become canonical tee validation ready"
        if validation_wait_for_canonical_runtime_ready; then
            validation_runtime_note "existing backend became canonical tee validation ready"
            return 0
        fi
        validation_show_runtime_probe_failure "$(validation_runtime_probe_json)"
        return 1
    fi

    backend_hostport="${BASE_URL#http://}"
    backend_host="${backend_hostport%:*}"
    backend_port="${backend_hostport##*:}"
    if [ "$backend_host" = "$backend_hostport" ]; then
        backend_port="8000"
    fi

    verifier_dir="$(validation_verifier_dir)"
    public_key_path="$(validation_attestation_public_key_path)"
    socket_path="$(validation_socket_path)"

    mkdir -p "$(dirname "${BACKEND_LOGFILE}")"
    validation_runtime_note "Starting backend with canonical tee validation config"
    POLICY_ENGINE=tee \
    ENDPOINT_TRUST_LEVEL=public_cloud \
    REQUIRE_TRUSTED_CONFIRMATION=true \
    ENABLE_SECURE_INFERENCE_CLASSIFIER=true \
    ENABLE_CONFIRMATION_HELPER_SURFACES=true \
    CONFIRMATION_HELPER_LOCALHOST_ONLY=true \
    TA_SOCKET_PATH="$socket_path" \
    TA_VERIFIER_DIR="$verifier_dir" \
    TA_REQUIRE_ATTESTATION_VERIFICATION=true \
    TA_ATTESTATION_PUBLIC_KEY_PATH="$public_key_path" \
    CONFIRMATION_API_AUTH_TOKEN="${CONFIRMATION_API_AUTH_TOKEN}" \
    BACKEND_HOST="$backend_host" \
    BACKEND_PORT="$backend_port" \
    BACKEND_RELOAD=false \
    bash scripts/runtime/run_backend.sh >"${BACKEND_LOGFILE}" 2>&1 &
    BACKEND_PID=$!
    STARTED_BACKEND=true

    if ! validation_wait_for_backend_ready || ! validation_wait_for_canonical_runtime_ready; then
        validation_show_backend_start_failure
        validation_show_runtime_probe_failure "$(validation_runtime_probe_json)"
        return 1
    fi

    validation_runtime_note "backend auto-started"
}
