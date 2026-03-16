#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")"

# shellcheck source=scripts/runtime/env_helpers.sh
. "$SCRIPT_DIR/env_helpers.sh"

cd "$PROJECT_ROOT"

SOCKET_PATH="$(normalize_nonblank "${TA_SOCKET_PATH:-}" "/tmp/tagw_ta.sock")"
STORAGE_DIR="$(normalize_nonblank "${TA_STORAGE_DIR:-}" "secure_engine/secure_storage")"
VERIFIER_DIR="$(normalize_nonblank "${TA_VERIFIER_DIR:-}" "secure_engine/verifier")"
PIDFILE="$(normalize_nonblank "${TA_PIDFILE:-}" ".mock_ta.pid")"
LOGFILE="$(normalize_nonblank "${TA_LOGFILE:-}" "logs/mock_ta.log")"
BINARY="$(normalize_nonblank "${TA_BINARY:-}" "./secure_engine/build/mock_ta")"
REPO_PYTHON_BIN=""

find_ta_pids() {
    ps -eo pid=,args= | awk -v sock="$SOCKET_PATH" -v bin="$BINARY" '
        $2 == bin && $3 == sock { print $1 }
    '
}

first_live_ta_pid() {
    local pid=""

    if [ -f "$PIDFILE" ]; then
        pid="$(tr -d '[:space:]' < "$PIDFILE")"
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            echo "$pid"
            return 0
        fi
    fi

    while read -r pid; do
        [ -n "$pid" ] || continue
        if kill -0 "$pid" 2>/dev/null; then
            echo "$pid"
            return 0
        fi
    done < <(find_ta_pids)

    return 1
}

wait_for_exit() {
    local pid="$1"
    local _attempt

    for _attempt in $(seq 1 25); do
        if ! kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

socket_accepts() {
    "$REPO_PYTHON_BIN" - "$SOCKET_PATH" <<'PY'
import socket
import sys

sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    sock.connect(sys.argv[1])
except OSError:
    raise SystemExit(1)
sock.close()
raise SystemExit(0)
PY
}

socket_probe_status() {
    if [ -z "$REPO_PYTHON_BIN" ]; then
        if ! REPO_PYTHON_BIN="$(resolve_repo_venv_python_bin 2>/dev/null)"; then
            REPO_PYTHON_BIN=""
            return 2
        fi
    fi

    if socket_accepts; then
        return 0
    fi
    return 1
}

cleanup_runtime_files() {
    rm -f "$SOCKET_PATH" "$PIDFILE"
}

stop_ta() {
    local quiet="${1:-false}"
    local stopped=0
    local pid

    if [ -f "$PIDFILE" ]; then
        pid="$(tr -d '[:space:]' < "$PIDFILE")"
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            if ! wait_for_exit "$pid"; then
                kill -9 "$pid" 2>/dev/null || true
                wait_for_exit "$pid" || true
            fi
            stopped=1
        fi
    fi

    while read -r pid; do
        [ -n "$pid" ] || continue
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            if ! wait_for_exit "$pid"; then
                kill -9 "$pid" 2>/dev/null || true
                wait_for_exit "$pid" || true
            fi
            stopped=1
        fi
    done < <(find_ta_pids)

    cleanup_runtime_files

    if [ "$quiet" != "true" ]; then
        if [ "$stopped" -eq 1 ]; then
            echo "Mock TA stopped"
        else
            echo "Mock TA not running"
        fi
    fi
}

wait_for_ready() {
    local pid="$1"
    local _attempt

    for _attempt in $(seq 1 25); do
        if ! kill -0 "$pid" 2>/dev/null; then
            return 1
        fi
        if [ -S "$SOCKET_PATH" ] && socket_accepts; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

launch_ta() {
    local use_sandbox="$1"
    local pid=""

    mkdir -p "$(dirname "$LOGFILE")"
    pid="$(
        "$REPO_PYTHON_BIN" - "$BINARY" "$SOCKET_PATH" "$STORAGE_DIR" "$VERIFIER_DIR" "$LOGFILE" "$use_sandbox" <<'PY'
import os
import subprocess
import sys

binary, socket_path, storage_dir, verifier_dir, log_path, use_sandbox = sys.argv[1:]
command = [binary, socket_path, "--storage", storage_dir, "--verifier", verifier_dir]
if use_sandbox == "true":
    command.append("--sandbox")

with open(log_path, "ab", buffering=0) as log_file:
    process = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=log_file,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )

print(process.pid)
PY
    )"
    echo "$pid" > "$PIDFILE"
}

start_ta() {
    REPO_PYTHON_BIN="$(resolve_repo_venv_python_bin)"
    make -C secure_engine mock-ta >/dev/null
    TA_VERIFIER_DIR="$VERIFIER_DIR" bash scripts/runtime/setup_ta.sh "$STORAGE_DIR" >/dev/null 2>&1
    stop_ta true

    echo "Starting mock TA on $SOCKET_PATH..."
    if grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null || [ -n "${WSL_DISTRO_NAME:-}" ]; then
        echo "WSL detected; starting mock TA without sandbox for compatibility..."
        launch_ta false
        if wait_for_ready "$(cat "$PIDFILE")"; then
            echo "Mock TA started without sandbox (PID: $(cat "$PIDFILE"))"
            return 0
        fi
        echo "Mock TA failed to start; see $LOGFILE"
        stop_ta true
        return 1
    fi

    launch_ta true
    if wait_for_ready "$(cat "$PIDFILE")"; then
        echo "Mock TA started with sandbox (PID: $(cat "$PIDFILE"))"
        return 0
    fi

    echo "Sandbox start failed or exited early; retrying without sandbox..."
    stop_ta true
    launch_ta false
    if wait_for_ready "$(cat "$PIDFILE")"; then
        echo "Mock TA started without sandbox (PID: $(cat "$PIDFILE"))"
        return 0
    fi

    echo "Mock TA failed to start; see $LOGFILE"
    stop_ta true
    return 1
}

status_ta() {
    local pid=""
    local probe_status=1

    if pid="$(first_live_ta_pid)"; then
        if [ -S "$SOCKET_PATH" ]; then
            if socket_probe_status; then
                probe_status=0
            else
                probe_status=$?
            fi
            if [ "$probe_status" -eq 0 ]; then
                echo "RUNNING (PID $pid, socket $SOCKET_PATH)"
                return 0
            fi
            if [ "$probe_status" -eq 2 ]; then
                echo "STARTED (PID $pid, socket $SOCKET_PATH, readiness probe unavailable: repository venv missing)"
                return 1
            fi
        fi
        echo "STARTED (PID $pid, socket not ready)"
        return 1
    fi

    if [ -S "$SOCKET_PATH" ]; then
        if socket_probe_status; then
            probe_status=0
        else
            probe_status=$?
        fi
        if [ "$probe_status" -eq 0 ]; then
            echo "SOCKET READY (PID unknown, socket $SOCKET_PATH)"
            return 1
        fi
        if [ "$probe_status" -eq 2 ]; then
            echo "SOCKET PRESENT (PID unknown, socket $SOCKET_PATH, readiness probe unavailable: repository venv missing)"
            return 1
        fi
    fi

    echo "STOPPED"
    return 1
}

case "${1:-}" in
    start)
        start_ta
        ;;
    stop)
        stop_ta "${2:-false}"
        ;;
    status)
        status_ta
        ;;
    *)
        echo "Usage: $0 <start|stop|status>" >&2
        exit 1
        ;;
esac
