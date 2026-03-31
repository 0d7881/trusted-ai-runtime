#!/usr/bin/env bash

validation_confirmation_api_auth_token() {
    if [ -n "${CONFIRMATION_API_AUTH_TOKEN:-}" ]; then
        printf '%s' "$CONFIRMATION_API_AUTH_TOKEN"
        return 0
    fi
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 16
        return 0
    fi
    od -An -N16 -tx1 /dev/urandom | tr -d ' \n'
}

validation_http_code() {
    curl -sf -o /dev/null -w '%{http_code}' "${BASE_URL}/health" 2>/dev/null || printf '000'
}

validation_backend_healthy() {
    [ "$(validation_http_code)" = "200" ]
}

validation_runtime_probe_http_code() {
    curl -s -o /dev/null -w '%{http_code}' \
        -H "X-Confirmation-Auth: ${CONFIRMATION_API_AUTH_TOKEN}" \
        "${BASE_URL}/api/validation/runtime" 2>/dev/null || printf '000'
}

validation_runtime_probe_json() {
    curl -sf \
        -H "X-Confirmation-Auth: ${CONFIRMATION_API_AUTH_TOKEN}" \
        "${BASE_URL}/api/validation/runtime" 2>/dev/null || true
}

validation_runtime_probe_ready() {
    local probe_json="${1:-}"

    [ -n "$probe_json" ] || return 1
    [ "$(printf '%s' "$probe_json" | jq -r '.canonical_validation_ready')" = "true" ]
}

validation_wait_for_http_ready() {
    local url="$1"
    local http_code

    for _ in $(seq 1 40); do
        http_code="$(curl -s -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || printf '000')"
        if [ "$http_code" = "200" ]; then
            return 0
        fi
        if [ -n "${STUB_OLLAMA_PID:-}" ] && ! kill -0 "$STUB_OLLAMA_PID" 2>/dev/null; then
            return 1
        fi
        sleep 0.25
    done
    return 1
}

validation_runtime_probe_matches_canonical_profile() {
    local probe_json="${1:-}"

    [ -n "$probe_json" ] || return 1
    printf '%s' "$probe_json" | jq -e '
        .engine == "tee"
        and .endpoint_trust_level == "public_cloud"
        and .require_trusted_confirmation == true
        and .enable_secure_inference_classifier == true
        and .ta_require_attestation_verification == true
    ' >/dev/null
}

validation_runtime_probe_has_terminal_blocker() {
    local probe_json="${1:-}"

    [ -n "$probe_json" ] || return 1
    printf '%s' "$probe_json" | jq -e '
        .canonical_validation_blockers | any(
            . == "policy_engine must be tee"
            or . == "endpoint_trust_level must be public_cloud"
            or . == "require_trusted_confirmation must be true"
            or . == "enable_secure_inference_classifier must be true"
            or . == "ta_require_attestation_verification must be true"
            or . == "Secure inference protocol is incompatible with the active TA runtime"
            or . == "Secure inference status response is invalid"
        )
    ' >/dev/null
}

validation_verifier_dir() {
    normalize_nonblank "${TA_VERIFIER_DIR:-}" "secure_engine/verifier"
}

validation_socket_path() {
    normalize_nonblank "${TA_SOCKET_PATH:-}" "/tmp/tagw_ta.sock"
}

validation_attestation_public_key_path() {
    local verifier_dir
    local configured_path

    verifier_dir="$(validation_verifier_dir)"
    configured_path="$(normalize_nonblank "${TA_ATTESTATION_PUBLIC_KEY_PATH:-}" "")"
    if [ -n "$configured_path" ]; then
        printf '%s' "$configured_path"
        return 0
    fi
    printf '%s' "${verifier_dir}/attest_public.pem"
}

validation_ta_ready() {
    bash scripts/runtime/manage_ta.sh status >/dev/null 2>&1
}

validation_wait_for_backend_ready() {
    local http_code

    for _ in $(seq 1 40); do
        http_code="$(validation_http_code)"
        if [ "$http_code" = "200" ]; then
            return 0
        fi
        if [ -n "${BACKEND_PID:-}" ] && ! kill -0 "$BACKEND_PID" 2>/dev/null; then
            return 1
        fi
        sleep 0.25
    done
    return 1
}

validation_wait_for_canonical_runtime_ready() {
    local probe_json

    for _ in $(seq 1 40); do
        probe_json="$(validation_runtime_probe_json)"
        if validation_runtime_probe_ready "$probe_json"; then
            return 0
        fi
        if validation_runtime_probe_has_terminal_blocker "$probe_json"; then
            return 2
        fi
        if [ -n "${BACKEND_PID:-}" ] && ! kill -0 "$BACKEND_PID" 2>/dev/null; then
            return 1
        fi
        sleep 0.25
    done
    return 1
}

validation_wait_for_pid_exit() {
    local pid="$1"

    for _ in $(seq 1 25); do
        if ! kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

validation_show_backend_start_failure() {
    if [ ! -f "${BACKEND_LOGFILE}" ]; then
        return 0
    fi
    echo "  [INFO] backend startup log tail:" >&2
    tail -n 20 "${BACKEND_LOGFILE}" >&2 || true
}

validation_runtime_note() {
    if [ "${QUIET:-false}" = false ]; then
        echo "  [INFO] $1"
    fi
}

validation_show_runtime_probe_failure() {
    local probe_json="$1"
    local probe_code
    local profile_summary

    probe_code="$(validation_runtime_probe_http_code)"
    if [ -z "$probe_json" ]; then
        echo "  [INFO] existing backend answered /health, but /api/validation/runtime returned HTTP ${probe_code}" >&2
        echo "  [INFO] ensure-runtime only reuses a backend that proves canonical tee validation readiness" >&2
        return 0
    fi

    profile_summary="$(
        printf '%s' "$probe_json" | jq -r '
            "engine=\(.engine) trust=\(.endpoint_trust_level) confirmation=\(.require_trusted_confirmation) " +
            "secure_inference=\(.enable_secure_inference_classifier) attest_verify=\(.ta_require_attestation_verification) " +
            "attestation=\(.attestation_state) runtime_ready=\(.secure_runtime_ready) storage=\(.storage_state // "unknown")"
        '
    )"
    echo "  [INFO] existing backend is not canonical tee validation runtime" >&2
    echo "  [INFO] ${profile_summary}" >&2
    printf '%s' "$probe_json" | jq -r '.canonical_validation_blockers[]? | "  [INFO] blocker: \(.)"' >&2 || true
}

validation_show_ollama_stub_failure() {
    local logfile="${VALIDATION_OLLAMA_STUB_LOGFILE:-logs/validate_ollama_stub.log}"

    if [ ! -f "$logfile" ]; then
        return 0
    fi
    echo "  [INFO] Ollama stub log tail:" >&2
    tail -n 20 "$logfile" >&2 || true
}
