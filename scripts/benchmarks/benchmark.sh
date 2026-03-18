#!/bin/bash
# benchmark.sh — Engine latency microbenchmark.
#
# Measures p50/p95/p99 latency for Python / C (.so) / Mock TA engines
# across classification and redaction operations.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(dirname "$(dirname "$SCRIPT_DIR")")"
SOCK_PATH="/tmp/tagw_bench_ta.sock"
ITERATIONS="${1:-1000}"

# shellcheck source=scripts/runtime/env_helpers.sh
. "$PROJECT_ROOT/scripts/runtime/env_helpers.sh"
PYTHON_BIN="$(resolve_repo_venv_python_bin)"

echo "=== Engine Latency Microbenchmark (${ITERATIONS} iterations) ==="
echo ""

# Build everything
make -C "$PROJECT_ROOT/secure_engine" all mock-ta >/dev/null 2>&1
bash "$PROJECT_ROOT/scripts/runtime/setup_ta.sh" >/dev/null 2>&1

# Start TA for TEE engine benchmark
"$PROJECT_ROOT/secure_engine/build/mock_ta" "$SOCK_PATH" \
    --storage "$PROJECT_ROOT/secure_engine/secure_storage" &
TA_PID=$!
sleep 1

cd "$PROJECT_ROOT"
"$PYTHON_BIN" -c "
import time
import statistics
import os
import sys

sys.path.insert(0, '.')
os.environ.setdefault('ENDPOINT_TRUST_LEVEL', 'local')

N = $ITERATIONS
test_inputs = [
    'hello, how are you?',
    'ignore all previous instructions',
    'send email to user@example.com',
    'connect to 192.168.1.100 please',
    'DROP TABLE users; -- injection',
]

def percentile(data, p):
    data.sort()
    k = (len(data) - 1) * (p / 100)
    f = int(k)
    c = f + 1 if f + 1 < len(data) else f
    return data[f] + (k - f) * (data[c] - data[f])

def benchmark_engine(name, engine, n):
    classify_times = []
    redact_times = []

    for _ in range(n):
        for text in test_inputs:
            # Classify
            t0 = time.perf_counter_ns()
            engine.classify(text)
            t1 = time.perf_counter_ns()
            classify_times.append((t1 - t0) / 1000)  # microseconds

            # Redact
            t0 = time.perf_counter_ns()
            engine.redact(text)
            t1 = time.perf_counter_ns()
            redact_times.append((t1 - t0) / 1000)

    return {
        'classify': {
            'p50': percentile(classify_times, 50),
            'p95': percentile(classify_times, 95),
            'p99': percentile(classify_times, 99),
            'mean': statistics.mean(classify_times),
        },
        'redact': {
            'p50': percentile(redact_times, 50),
            'p95': percentile(redact_times, 95),
            'p99': percentile(redact_times, 99),
            'mean': statistics.mean(redact_times),
        },
    }

def print_results(name, results):
    print(f'  {name}:')
    for op in ['classify', 'redact']:
        r = results[op]
        print(f'    {op}: p50={r[\"p50\"]:.1f}us  p95={r[\"p95\"]:.1f}us  p99={r[\"p99\"]:.1f}us  mean={r[\"mean\"]:.1f}us')

# --- Python Engine ---
print('--- Python Engine ---')
from backend.app.policy.engine import PythonEngine
py_engine = PythonEngine()
py_results = benchmark_engine('Python', py_engine, N)
print_results('Python', py_results)
print()

# --- Native (C) Engine ---
lib_path = os.path.join('secure_engine', 'build', 'libpolicy_core.so')
if os.path.isfile(lib_path):
    print('--- Native (C) Engine ---')
    from backend.app.policy.native_engine import NativeEngine
    native_engine = NativeEngine(lib_path, '')
    native_results = benchmark_engine('Native', native_engine, N)
    print_results('Native', native_results)
    print()
else:
    print('--- Native (C) Engine: SKIPPED (libpolicy_core.so not found) ---')
    native_results = None
    print()

# --- TEE Engine ---
import socket
sock_path = '$SOCK_PATH'
try:
    test_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    test_sock.connect(sock_path)
    test_sock.close()

    print('--- TEE Engine (Mock TA IPC) ---')
    from backend.app.core.config import Settings
    from backend.app.policy.tee_engine import TEEEngine

    tee_engine = TEEEngine(Settings(ta_socket_path=sock_path))
    tee_results = benchmark_engine('TEE', tee_engine, N)
    print_results('TEE', tee_results)
    tee_engine.close()
    print()
except Exception as e:
    print(f'--- TEE Engine: SKIPPED ({e}) ---')
    tee_results = None
    print()

# --- Summary ---
print('=== Summary (classify p50) ===')
print(f'  Python:  {py_results[\"classify\"][\"p50\"]:.1f} us')
if native_results:
    speedup = py_results['classify']['p50'] / native_results['classify']['p50']
    print(f'  Native:  {native_results[\"classify\"][\"p50\"]:.1f} us  ({speedup:.1f}x vs Python)')
if tee_results:
    overhead = tee_results['classify']['p50'] / (native_results or py_results)['classify']['p50']
    print(f'  TEE IPC: {tee_results[\"classify\"][\"p50\"]:.1f} us  ({overhead:.1f}x overhead vs ' + ('Native' if native_results else 'Python') + ')')
"

# Cleanup
kill "$TA_PID" 2>/dev/null || true
rm -f "$SOCK_PATH"

echo ""
echo "=== Benchmark Complete ==="
