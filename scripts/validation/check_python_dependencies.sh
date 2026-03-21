#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")"

# shellcheck source=scripts/runtime/env_helpers.sh
. "$PROJECT_ROOT/scripts/runtime/env_helpers.sh"

cd "$PROJECT_ROOT"

if ! PYTHON_BIN="$(resolve_repo_venv_python_bin)"; then
    exit 1
fi

generate_runtime_audit_requirements() {
    "$PYTHON_BIN" scripts/validation/generate_runtime_audit_requirements.py backend/requirements.txt
}

echo "--- pip check ---"
"$PYTHON_BIN" -m pip check
echo "  [PASS] pip dependency graph is consistent"

if "$PYTHON_BIN" -m pip show pip-audit >/dev/null 2>&1; then
    runtime_audit_requirements="$(mktemp /tmp/trusted-ai-runtime-pip-audit.XXXXXX)"
    trap 'rm -f "${runtime_audit_requirements}"' EXIT
    generate_runtime_audit_requirements > "${runtime_audit_requirements}"

    echo "--- pip-audit (runtime requirements only) ---"
    "$PYTHON_BIN" -m pip_audit \
        --requirement "${runtime_audit_requirements}" \
        --no-deps \
        --disable-pip
    echo "  [PASS] pip-audit (runtime requirements only)"
else
    echo "  [INFO] pip-audit not installed; skipped vulnerability audit"
fi
