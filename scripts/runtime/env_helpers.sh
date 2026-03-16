#!/usr/bin/env bash

RUNTIME_ENV_HELPERS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUNTIME_ENV_HELPERS_REPO_ROOT="$(dirname "$(dirname "$RUNTIME_ENV_HELPERS_DIR")")"

trim_env_value() {
    local value="${1-}"

    value="${value#"${value%%[![:space:]]*}"}"
    value="${value%"${value##*[![:space:]]}"}"
    printf '%s' "$value"
}

normalize_nonblank() {
    local trimmed_value fallback

    trimmed_value="$(trim_env_value "${1-}")"
    fallback="$2"
    if [ -z "$trimmed_value" ]; then
        printf '%s' "$fallback"
        return 0
    fi
    printf '%s' "$trimmed_value"
}

resolve_repo_venv_python_bin() {
    local python_bin="${RUNTIME_ENV_HELPERS_REPO_ROOT}/.venv/bin/python3"

    if [ ! -x "$python_bin" ]; then
        echo "Repository Python interpreter not found: $python_bin" >&2
        echo "Run 'make install' to create the repository venv." >&2
        return 1
    fi

    printf '%s' "$python_bin"
}
