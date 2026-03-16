#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")"

# shellcheck source=scripts/runtime/env_helpers.sh
. "$SCRIPT_DIR/env_helpers.sh"

cd "$PROJECT_ROOT"

PYTHON_BIN="$(resolve_repo_venv_python_bin)"
BACKEND_HOST="${BACKEND_HOST:-127.0.0.1}"
BACKEND_PORT="${BACKEND_PORT:-8000}"
BACKEND_RELOAD="$(normalize_nonblank "${BACKEND_RELOAD:-}" "true")"

configure_wsl_ollama_bridge() {
    local gateway=""

    if [ -n "${OLLAMA_BASE_URL:-}" ]; then
        return 0
    fi

    if ! grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null && [ -z "${WSL_DISTRO_NAME:-}" ]; then
        return 0
    fi

    if getent hosts host.docker.internal >/dev/null 2>&1; then
        export OLLAMA_BASE_URL="http://host.docker.internal:11434"
        echo "OLLAMA_BASE_URL not set; using WSL host bridge: $OLLAMA_BASE_URL"
        return 0
    fi

    gateway="$(ip route | awk '/^default / {print $3; exit}')"
    if [ -n "$gateway" ]; then
        export OLLAMA_BASE_URL="http://$gateway:11434"
        echo "OLLAMA_BASE_URL not set; using WSL gateway: $OLLAMA_BASE_URL"
    fi
}

reload_args=()
case "$BACKEND_RELOAD" in
    true|1|yes)
        reload_args+=(--reload)
        ;;
    false|0|no)
        ;;
    *)
        echo "Invalid BACKEND_RELOAD value: $BACKEND_RELOAD" >&2
        echo "Use one of: true, false, 1, 0, yes, no." >&2
        exit 1
        ;;
esac

configure_wsl_ollama_bridge

exec "$PYTHON_BIN" -m uvicorn backend.app.main:app \
    --host "$BACKEND_HOST" \
    --port "$BACKEND_PORT" \
    "${reload_args[@]}"
