#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")"

cd "$PROJECT_ROOT"

mapfile -t tracked_files < <(git ls-files '*.sh' '.githooks/*')
shell_files=()

for file in "${tracked_files[@]}"; do
    if [ ! -f "$file" ]; then
        continue
    fi
    if head -n 1 "$file" | grep -Eq '^#!.*(ba)?sh'; then
        shell_files+=("$file")
    fi
done

if [ "${#shell_files[@]}" -eq 0 ]; then
    echo "No shell scripts found."
    exit 0
fi

echo "--- Bash syntax check ---"
bash -n "${shell_files[@]}"
echo "  [PASS] bash -n on ${#shell_files[@]} shell scripts"

if command -v shellcheck >/dev/null 2>&1; then
    echo "--- ShellCheck ---"
    shellcheck -x "${shell_files[@]}"
    echo "  [PASS] shellcheck on ${#shell_files[@]} shell scripts"
else
    echo "  [INFO] shellcheck not installed; skipped semantic shell lint"
fi
