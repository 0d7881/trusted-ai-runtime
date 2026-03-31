"""Tests for public validation and runtime helper contracts."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

from backend.app.core.config import DEFAULT_TA_SOCKET_PATH

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_code_size_module():
    module_path = REPO_ROOT / "scripts/validation/check_code_size_budget.py"
    spec = importlib.util.spec_from_file_location("check_code_size_budget", module_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _git(repo_root: Path, *args: str) -> None:
    git_bin = shutil.which("git")
    assert git_bin is not None
    subprocess.run(  # noqa: S603
        [git_bin, *args],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )


def test_validate_control_plane_live_target_runs_through_isolated_wrapper() -> None:
    make_bin = shutil.which("make")
    assert make_bin is not None

    result = subprocess.run(  # noqa: S603
        [make_bin, "-n", "validate-control-plane-live"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    assert "scripts/validation/run_isolated_validation.sh" in result.stdout
    assert (
        "scripts/validation/validate_control_plane.sh --ensure-runtime --stub-ollama"
        in result.stdout
    )


def test_check_target_runs_public_gate_set() -> None:
    make_bin = shutil.which("make")
    assert make_bin is not None

    result = subprocess.run(  # noqa: S603
        [make_bin, "-n", "check"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    assert "make setup-ta" in result.stdout
    assert "make -C secure_engine test" in result.stdout
    assert "make lint" in result.stdout
    assert "make format-check" in result.stdout
    assert "make typecheck" in result.stdout
    assert "make lint-imports" in result.stdout
    assert "pytest -q" in result.stdout
    assert "check-code-size" in result.stdout
    assert "scripts/validation/check_code_size_budget.py --all-files" in result.stdout


def test_lint_imports_target_runs_import_linter() -> None:
    make_bin = shutil.which("make")
    assert make_bin is not None

    result = subprocess.run(  # noqa: S603
        [make_bin, "-n", "lint-imports"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    assert "./.venv/bin/lint-imports" in result.stdout


def test_validate_threat_cases_target_invokes_validator() -> None:
    make_bin = shutil.which("make")
    assert make_bin is not None

    result = subprocess.run(  # noqa: S603
        [make_bin, "-n", "validate-threat-cases"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    assert "scripts/validation/run_isolated_validation.sh" in result.stdout
    assert "scripts/validation/validate_threat_cases.sh --ensure-runtime" in result.stdout


def test_check_security_runs_runtime_validators() -> None:
    make_bin = shutil.which("make")
    assert make_bin is not None

    result = subprocess.run(  # noqa: S603
        [make_bin, "-n", "check-security"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    assert "check-shell-scripts" in result.stdout
    assert "check-python-deps" in result.stdout
    assert "make -C secure_engine sanitize" in result.stdout
    assert "validate-threat-cases" in result.stdout
    assert "validate-control-plane" in result.stdout
    assert "validate-execution-evidence" in result.stdout


def test_check_code_size_target_runs_all_files_mode() -> None:
    make_bin = shutil.which("make")
    assert make_bin is not None

    result = subprocess.run(  # noqa: S603
        [make_bin, "-n", "check-code-size"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    assert "scripts/validation/check_code_size_budget.py --all-files" in result.stdout


def test_incremental_code_size_target_keeps_default_changed_files_mode() -> None:
    make_bin = shutil.which("make")
    assert make_bin is not None

    result = subprocess.run(  # noqa: S603
        [make_bin, "-n", "check-code-size-incremental"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    assert "scripts/validation/check_code_size_budget.py --all-files" not in result.stdout
    assert "scripts/validation/check_code_size_budget.py" in result.stdout


def test_code_size_gate_ignores_unchanged_history_without_all_files(tmp_path, monkeypatch) -> None:
    gate = _load_code_size_module()
    repo_root = tmp_path
    (repo_root / "backend/app/service").mkdir(parents=True)
    (repo_root / "scripts/validation").mkdir(parents=True)
    (repo_root / "scripts/validation/code_size_exemptions.json").write_text(
        "[]",
        encoding="utf-8",
    )
    _git(repo_root, "init")
    _git(repo_root, "config", "user.email", "test@example.com")
    _git(repo_root, "config", "user.name", "Test User")

    oversized_file = repo_root / "backend/app/service/oversized.py"
    oversized_file.write_text("\n".join(["value = 1"] * 701), encoding="utf-8")
    _git(repo_root, "add", "backend/app/service/oversized.py")
    _git(repo_root, "commit", "-m", "initial")

    monkeypatch.setattr(gate, "REPO_ROOT", repo_root)
    monkeypatch.setattr(
        gate,
        "EXEMPTIONS_PATH",
        repo_root / "scripts/validation/code_size_exemptions.json",
    )

    assert gate.main([]) == 0
    assert gate.main(["--all-files"]) == 1


def test_code_size_gate_fails_for_changed_overbudget_production_file(
    tmp_path,
    monkeypatch,
) -> None:
    gate = _load_code_size_module()
    repo_root = tmp_path
    (repo_root / "backend/app/service").mkdir(parents=True)
    (repo_root / "scripts/validation").mkdir(parents=True)
    (repo_root / "scripts/validation/code_size_exemptions.json").write_text(
        "[]",
        encoding="utf-8",
    )
    _git(repo_root, "init")
    _git(repo_root, "config", "user.email", "test@example.com")
    _git(repo_root, "config", "user.name", "Test User")

    tracked_file = repo_root / "backend/app/service/example.py"
    tracked_file.write_text("value = 1\n", encoding="utf-8")
    _git(repo_root, "add", "backend/app/service/example.py")
    _git(repo_root, "commit", "-m", "initial")

    tracked_file.write_text("\n".join(["value = 1"] * 701), encoding="utf-8")

    monkeypatch.setattr(gate, "REPO_ROOT", repo_root)
    monkeypatch.setattr(
        gate,
        "EXEMPTIONS_PATH",
        repo_root / "scripts/validation/code_size_exemptions.json",
    )

    assert gate.main([]) == 1


def test_code_size_gate_all_files_ignores_macro_and_struct_headers(
    tmp_path,
    monkeypatch,
) -> None:
    gate = _load_code_size_module()
    repo_root = tmp_path
    (repo_root / "secure_engine/src/evidence").mkdir(parents=True)
    (repo_root / "scripts/validation").mkdir(parents=True)
    (repo_root / "scripts/validation/code_size_exemptions.json").write_text(
        "[]",
        encoding="utf-8",
    )
    _git(repo_root, "init")
    _git(repo_root, "config", "user.email", "test@example.com")
    _git(repo_root, "config", "user.name", "Test User")

    header = repo_root / "secure_engine/src/evidence/session_mgr.h"
    header.write_text(
        textwrap.dedent(
            """\
            #ifndef SESSION_MGR_H
            #define SESSION_MGR_H

            #define MAX_CONFIRMATION_MATERIAL \\
                ((sizeof("confirm|") - 1) + \\
                 64 + 1)

            typedef struct {
                int value;
            } SecureSession;

            int session_open(const char *request_id, SecureSession *out);

            #endif
            """
        ),
        encoding="utf-8",
    )
    _git(repo_root, "add", "secure_engine/src/evidence/session_mgr.h")
    _git(repo_root, "commit", "-m", "initial")

    monkeypatch.setattr(gate, "REPO_ROOT", repo_root)
    monkeypatch.setattr(
        gate,
        "EXEMPTIONS_PATH",
        repo_root / "scripts/validation/code_size_exemptions.json",
    )

    assert gate.main(["--all-files"]) == 0


def test_validate_shared_buffer_lineage_target_invokes_validator() -> None:
    make_bin = shutil.which("make")
    assert make_bin is not None

    result = subprocess.run(  # noqa: S603
        [make_bin, "-n", "validate-shared-buffer-lineage"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    assert "scripts/validation/validate_shared_buffer_lineage.sh --ensure-runtime" in result.stdout


def test_validate_execution_evidence_target_invokes_validator() -> None:
    make_bin = shutil.which("make")
    assert make_bin is not None

    result = subprocess.run(  # noqa: S603
        [make_bin, "-n", "validate-execution-evidence"],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    assert "scripts/validation/validate_execution_evidence.sh --ensure-runtime" in result.stdout


def test_proof_path_gate_runs_shared_buffer_lineage_validation() -> None:
    gate_script = (REPO_ROOT / "scripts/validation/run_proof_path_gate.sh").read_text(
        encoding="utf-8"
    )

    assert "backend/tests/test_chat_audit.py" in gate_script
    assert "backend/tests/test_internal_confirmation_lineage.py" in gate_script
    assert "scripts/validation/validate_execution_evidence.sh --ensure-runtime" in gate_script
    assert "scripts/validation/validate_shared_buffer_lineage.sh --ensure-runtime" in gate_script
    assert "scripts/validation/run_isolated_validation.sh" in gate_script
    assert "sample_data/action_cases/long_structured_intent_approval.json" in gate_script
    assert "validate_control_plane.sh --dry-run --ensure-runtime" in gate_script


def test_validate_execution_evidence_script_checks_prompt_inventory_invariance() -> None:
    validation_script = (REPO_ROOT / "scripts/validation/validate_execution_evidence.py").read_text(
        encoding="utf-8"
    )

    assert "infer_risk_from_prompt" in validation_script
    assert "get_measurement_log" in validation_script
    assert "prompt execution inventory invariance: PASS" in validation_script


def test_validate_shared_buffer_lineage_script_checks_global_buffer_events() -> None:
    validation_script = (
        REPO_ROOT / "scripts/validation/validate_shared_buffer_lineage.py"
    ).read_text(encoding="utf-8")

    assert "get_measurement_log" in validation_script
    assert '"buffer_register"' in validation_script
    assert '"buffer_release"' in validation_script


def test_proof_path_contracts_cover_confirmation_surface_projection_helpers() -> None:
    contracts_script = (REPO_ROOT / "scripts/validation/check_proof_path_contracts.py").read_text(
        encoding="utf-8"
    )

    assert "challenge_result_payload_from_surface" in contracts_script
    assert "approve_result_payload_from_surface" in contracts_script
    assert "validate_execution_binding_contract" in contracts_script
    assert "validate_intent_adjudication_digest" in contracts_script


def test_runtime_env_helpers_resolve_repo_venv_python_only() -> None:
    helpers_path = REPO_ROOT / "scripts/runtime/env_helpers.sh"
    bash_bin = shutil.which("bash")
    ignored_python = str(REPO_ROOT / "missing-python-bin")
    assert bash_bin is not None

    result = subprocess.run(  # noqa: S603
        [
            bash_bin,
            "-lc",
            f'. "{helpers_path}"; resolve_repo_venv_python_bin',
        ],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "BACKEND_PYTHON_BIN": ignored_python,
            "VENV_PY": "python3",
        },
    )

    assert result.stdout.strip() == str(REPO_ROOT / ".venv/bin/python3")


def test_runtime_env_helpers_fail_closed_when_repo_venv_missing(tmp_path) -> None:
    helpers_path = REPO_ROOT / "scripts/runtime/env_helpers.sh"
    copied_helpers = tmp_path / "scripts/runtime/env_helpers.sh"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None

    copied_helpers.parent.mkdir(parents=True, exist_ok=True)
    copied_helpers.write_text(helpers_path.read_text(encoding="utf-8"), encoding="utf-8")

    result = subprocess.run(  # noqa: S603
        [
            bash_bin,
            "-lc",
            f'. "{copied_helpers}"; resolve_repo_venv_python_bin',
        ],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode != 0
    assert "Run 'make install' to create the repository venv." in result.stderr


def test_isolated_validation_wrapper_clears_legacy_python_env(tmp_path) -> None:
    wrapper_path = REPO_ROOT / "scripts/validation/run_isolated_validation.sh"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None
    runtime_dir = tmp_path / "isolated-runtime"
    shared_dir = tmp_path / "shared-runtime"
    ignored_python = str(tmp_path / "missing-python-bin")
    env = os.environ.copy()
    env.update(
        {
            "BACKEND_PYTHON_BIN": ignored_python,
            "VENV_PY": "python3",
            "BACKEND_URL": "http://127.0.0.1:8000",
            "TA_BINARY": str(shared_dir / "external-mock-ta"),
            "TA_SOCKET_PATH": str(shared_dir / "shared-runtime.sock"),
            "TA_VERIFIER_DIR": str(shared_dir / "shared-verifier"),
            "TA_ATTESTATION_PUBLIC_KEY_PATH": str(
                shared_dir / "shared-verifier" / "attest_public.pem"
            ),
            "VALIDATION_BACKEND_LOGFILE": str(shared_dir / "shared-backend.log"),
            "VALIDATION_OLLAMA_STUB_PORT": "19999",
            "ISOLATED_VALIDATION_RUNTIME_DIR": f" {runtime_dir} ",
            "ISOLATED_VALIDATION_BACKEND_PORT": " 18080 ",
            "ISOLATED_VALIDATION_OLLAMA_STUB_PORT": " 19090 ",
        }
    )
    command = [
        bash_bin,
        str(wrapper_path),
        sys.executable,
        "-c",
        (
            "import json, os; "
            "print(json.dumps({"
            "'BACKEND_URL': os.environ['BACKEND_URL'], "
            "'BACKEND_PYTHON_BIN': os.environ.get('BACKEND_PYTHON_BIN'), "
            "'TA_BINARY': os.environ['TA_BINARY'], "
            "'TA_SOCKET_PATH': os.environ['TA_SOCKET_PATH'], "
            "'TA_PIDFILE': os.environ['TA_PIDFILE'], "
            "'TA_LOGFILE': os.environ['TA_LOGFILE'], "
            "'TA_STORAGE_DIR': os.environ['TA_STORAGE_DIR'], "
            "'TA_VERIFIER_DIR': os.environ['TA_VERIFIER_DIR'], "
            "'TA_ATTESTATION_PUBLIC_KEY_PATH': os.environ['TA_ATTESTATION_PUBLIC_KEY_PATH'], "
            "'VALIDATION_BACKEND_LOGFILE': os.environ['VALIDATION_BACKEND_LOGFILE'], "
            "'VALIDATION_OLLAMA_STUB_PORT': os.environ['VALIDATION_OLLAMA_STUB_PORT'], "
            "'VALIDATION_OLLAMA_STUB_LOGFILE': os.environ['VALIDATION_OLLAMA_STUB_LOGFILE'], "
            "'VENV_PY': os.environ.get('VENV_PY')"
            "}, sort_keys=True))"
        ),
    ]

    result = subprocess.run(  # noqa: S603
        command,
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )
    exported = json.loads(result.stdout)

    assert exported["BACKEND_URL"] == "http://127.0.0.1:18080"
    assert exported["BACKEND_PYTHON_BIN"] is None
    assert exported["TA_BINARY"] == "./secure_engine/build/mock_ta"
    assert exported["TA_SOCKET_PATH"] == str(
        Path(tempfile.gettempdir()) / "tagw_ta_validate_18080.sock"
    )
    assert exported["TA_PIDFILE"] == str(runtime_dir / "mock_ta.pid")
    assert exported["TA_LOGFILE"] == str(runtime_dir / "mock_ta.log")
    assert exported["TA_STORAGE_DIR"] == str(runtime_dir / "secure_storage")
    assert exported["TA_VERIFIER_DIR"] == str(runtime_dir / "verifier")
    assert exported["TA_ATTESTATION_PUBLIC_KEY_PATH"] == str(
        runtime_dir / "verifier" / "attest_public.pem"
    )
    assert exported["VALIDATION_BACKEND_LOGFILE"] == str(runtime_dir / "backend.log")
    assert exported["VALIDATION_OLLAMA_STUB_PORT"] == "19090"
    assert exported["VALIDATION_OLLAMA_STUB_LOGFILE"] == str(runtime_dir / "ollama_stub.log")
    assert exported["VENV_PY"] is None


def test_manage_ta_status_reports_started_without_repo_venv_when_pid_is_live(tmp_path) -> None:
    env_helpers_path = REPO_ROOT / "scripts/runtime/env_helpers.sh"
    manage_ta_path = REPO_ROOT / "scripts/runtime/manage_ta.sh"
    copied_env_helpers = tmp_path / "scripts/runtime/env_helpers.sh"
    copied_manage_ta = tmp_path / "scripts/runtime/manage_ta.sh"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None

    copied_env_helpers.parent.mkdir(parents=True, exist_ok=True)
    copied_env_helpers.write_text(env_helpers_path.read_text(encoding="utf-8"), encoding="utf-8")
    copied_manage_ta.write_text(manage_ta_path.read_text(encoding="utf-8"), encoding="utf-8")

    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    pidfile = tmp_path / ".mock_ta.pid"
    pidfile.write_text(f"{sleeper.pid}\n", encoding="utf-8")

    try:
        result = subprocess.run(  # noqa: S603
            [bash_bin, str(copied_manage_ta), "status"],
            cwd=tmp_path,
            check=False,
            capture_output=True,
            text=True,
            env={
                **os.environ,
                "TA_PIDFILE": str(pidfile),
                "TA_SOCKET_PATH": str(tmp_path / "missing-ta.sock"),
            },
        )
    finally:
        sleeper.terminate()
        sleeper.wait(timeout=5)

    assert result.returncode != 0
    pid = pidfile.read_text(encoding="utf-8").strip()
    expected_status = f"STARTED (PID {pid}, socket not ready)"
    assert result.stdout.strip() == expected_status
    assert result.stderr == ""


def test_manage_ta_status_reports_probe_unavailable_without_repo_venv(tmp_path) -> None:
    env_helpers_path = REPO_ROOT / "scripts/runtime/env_helpers.sh"
    manage_ta_path = REPO_ROOT / "scripts/runtime/manage_ta.sh"
    copied_env_helpers = tmp_path / "scripts/runtime/env_helpers.sh"
    copied_manage_ta = tmp_path / "scripts/runtime/manage_ta.sh"
    bash_bin = shutil.which("bash")
    socket_path = tmp_path / "mock-ta.sock"
    assert bash_bin is not None

    copied_env_helpers.parent.mkdir(parents=True, exist_ok=True)
    copied_env_helpers.write_text(env_helpers_path.read_text(encoding="utf-8"), encoding="utf-8")
    copied_manage_ta.write_text(manage_ta_path.read_text(encoding="utf-8"), encoding="utf-8")

    socket_server = subprocess.Popen(  # noqa: S603
        [
            sys.executable,
            "-c",
            (
                "import socket, sys, time; "
                "sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); "
                "sock.bind(sys.argv[1]); "
                "sock.listen(); "
                "time.sleep(30)"
            ),
            str(socket_path),
        ]
    )

    try:
        for _ in range(40):
            if socket_path.exists():
                break
            time.sleep(0.05)
        result = subprocess.run(  # noqa: S603
            [bash_bin, str(copied_manage_ta), "status"],
            cwd=tmp_path,
            check=False,
            capture_output=True,
            text=True,
            env={**os.environ, "TA_SOCKET_PATH": str(socket_path)},
        )
    finally:
        socket_server.terminate()
        socket_server.wait(timeout=5)

    assert result.returncode != 0
    assert result.stdout.strip() == (
        "SOCKET PRESENT "
        f"(PID unknown, socket {socket_path}, readiness probe unavailable: repository venv missing)"
    )
    assert result.stderr == ""


def test_manage_ta_status_reports_pid_and_socket_when_probe_unavailable(tmp_path) -> None:
    env_helpers_path = REPO_ROOT / "scripts/runtime/env_helpers.sh"
    manage_ta_path = REPO_ROOT / "scripts/runtime/manage_ta.sh"
    copied_env_helpers = tmp_path / "scripts/runtime/env_helpers.sh"
    copied_manage_ta = tmp_path / "scripts/runtime/manage_ta.sh"
    bash_bin = shutil.which("bash")
    socket_path = tmp_path / "mock-ta.sock"
    assert bash_bin is not None

    copied_env_helpers.parent.mkdir(parents=True, exist_ok=True)
    copied_env_helpers.write_text(env_helpers_path.read_text(encoding="utf-8"), encoding="utf-8")
    copied_manage_ta.write_text(manage_ta_path.read_text(encoding="utf-8"), encoding="utf-8")

    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    socket_server = subprocess.Popen(  # noqa: S603
        [
            sys.executable,
            "-c",
            (
                "import socket, sys, time; "
                "sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); "
                "sock.bind(sys.argv[1]); "
                "sock.listen(); "
                "time.sleep(30)"
            ),
            str(socket_path),
        ]
    )
    pidfile = tmp_path / ".mock_ta.pid"
    pidfile.write_text(f"{sleeper.pid}\n", encoding="utf-8")

    try:
        for _ in range(40):
            if socket_path.exists():
                break
            time.sleep(0.05)
        result = subprocess.run(  # noqa: S603
            [bash_bin, str(copied_manage_ta), "status"],
            cwd=tmp_path,
            check=False,
            capture_output=True,
            text=True,
            env={
                **os.environ,
                "TA_PIDFILE": str(pidfile),
                "TA_SOCKET_PATH": str(socket_path),
            },
        )
    finally:
        socket_server.terminate()
        socket_server.wait(timeout=5)
        sleeper.terminate()
        sleeper.wait(timeout=5)

    assert result.returncode != 0
    pid = pidfile.read_text(encoding="utf-8").strip()
    assert result.stdout.strip() == (
        "STARTED "
        f"(PID {pid}, socket {socket_path}, readiness probe unavailable: repository venv missing)"
    )
    assert result.stderr == ""


def test_status_script_falls_back_to_nonblank_mock_ta_line(tmp_path) -> None:
    env_helpers_path = REPO_ROOT / "scripts/runtime/env_helpers.sh"
    status_path = REPO_ROOT / "scripts/runtime/status.sh"
    copied_env_helpers = tmp_path / "scripts/runtime/env_helpers.sh"
    copied_status = tmp_path / "scripts/runtime/status.sh"
    fake_manage_ta = tmp_path / "scripts/runtime/manage_ta.sh"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None

    copied_env_helpers.parent.mkdir(parents=True, exist_ok=True)
    copied_env_helpers.write_text(env_helpers_path.read_text(encoding="utf-8"), encoding="utf-8")
    copied_status.write_text(status_path.read_text(encoding="utf-8"), encoding="utf-8")
    fake_manage_ta.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
    fake_manage_ta.chmod(0o755)

    result = subprocess.run(  # noqa: S603
        [bash_bin, str(copied_status)],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "BACKEND_URL": "http://127.0.0.1:9"},
    )

    assert result.returncode != 0
    assert "Mock TA:      STATUS CHECK FAILED" in result.stdout


def test_runtime_helpers_normalize_blank_proof_sensitive_paths() -> None:
    helpers_path = REPO_ROOT / "scripts/validation/runtime_helpers.sh"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None
    env = os.environ.copy()
    env.update(
        {
            "TA_SOCKET_PATH": "   ",
            "TA_VERIFIER_DIR": "",
            "TA_ATTESTATION_PUBLIC_KEY_PATH": "   ",
        }
    )

    result = subprocess.run(  # noqa: S603
        [
            bash_bin,
            "-lc",
            (
                f'. "{helpers_path}"; '
                'printf "%s\\n%s\\n%s\\n" '
                '"$(validation_socket_path)" '
                '"$(validation_verifier_dir)" '
                '"$(validation_attestation_public_key_path)"'
            ),
        ],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )

    assert result.stdout.splitlines() == [
        DEFAULT_TA_SOCKET_PATH,
        "secure_engine/verifier",
        "secure_engine/verifier/attest_public.pem",
    ]


def test_runtime_helpers_trim_wrapped_nonblank_proof_sensitive_paths(tmp_path) -> None:
    helpers_path = REPO_ROOT / "scripts/validation/runtime_helpers.sh"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None
    socket_path = tmp_path / "tagw.sock"
    env = os.environ.copy()
    env.update(
        {
            "TA_SOCKET_PATH": f" {socket_path} ",
            "TA_VERIFIER_DIR": " secure_engine/verifier ",
            "TA_ATTESTATION_PUBLIC_KEY_PATH": " secure_engine/verifier/attest_public.pem ",
        }
    )

    result = subprocess.run(  # noqa: S603
        [
            bash_bin,
            "-lc",
            (
                f'. "{helpers_path}"; '
                'printf "%s\\n%s\\n%s\\n" '
                '"$(validation_socket_path)" '
                '"$(validation_verifier_dir)" '
                '"$(validation_attestation_public_key_path)"'
            ),
        ],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
        env=env,
    )

    assert result.stdout.splitlines() == [
        str(socket_path),
        "secure_engine/verifier",
        "secure_engine/verifier/attest_public.pem",
    ]


def test_runtime_helpers_detect_terminal_protocol_blocker() -> None:
    helpers_path = REPO_ROOT / "scripts/validation/runtime_helpers.sh"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None
    probe_json = json.dumps(
        {
            "canonical_validation_blockers": [
                "Secure inference protocol is incompatible with the active TA runtime",
                "secure_runtime.ready must be true",
            ]
        }
    )

    result = subprocess.run(  # noqa: S603
        [
            bash_bin,
            "-lc",
            (
                f'. "{helpers_path}"; '
                f"probe_json='{probe_json}'; "
                'validation_runtime_probe_has_terminal_blocker "$probe_json"'
            ),
        ],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0


def test_runtime_helpers_do_not_treat_probe_timeout_as_terminal_blocker() -> None:
    helpers_path = REPO_ROOT / "scripts/validation/runtime_helpers.sh"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None
    probe_json = json.dumps(
        {
            "canonical_validation_blockers": [
                "Protected secure inference pipeline is not ready (protocol probe timed out)",
                "secure_runtime.ready must be true",
            ]
        }
    )

    result = subprocess.run(  # noqa: S603
        [
            bash_bin,
            "-lc",
            (
                f'. "{helpers_path}"; '
                f"probe_json='{probe_json}'; "
                'validation_runtime_probe_has_terminal_blocker "$probe_json"'
            ),
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 1


def test_runtime_helpers_do_not_treat_protocol_unavailable_as_terminal_blocker() -> None:
    helpers_path = REPO_ROOT / "scripts/validation/runtime_helpers.sh"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None
    probe_json = json.dumps(
        {
            "canonical_validation_blockers": [
                "Secure inference protocol is not available in the active TA runtime",
                "secure_runtime.ready must be true",
            ]
        }
    )

    result = subprocess.run(  # noqa: S603
        [
            bash_bin,
            "-lc",
            (
                f'. "{helpers_path}"; '
                f"probe_json='{probe_json}'; "
                'validation_runtime_probe_has_terminal_blocker "$probe_json"'
            ),
        ],
        cwd=REPO_ROOT,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 1


def test_runtime_helpers_wait_stops_on_terminal_blocker() -> None:
    helpers_path = REPO_ROOT / "scripts/validation/runtime_helpers.sh"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None
    probe_json = json.dumps(
        {
            "canonical_validation_ready": False,
            "canonical_validation_blockers": [
                "Secure inference protocol is incompatible with the active TA runtime",
                "secure_runtime.ready must be true",
            ],
        }
    )

    result = subprocess.run(  # noqa: S603
        [
            bash_bin,
            "-lc",
            (
                f'. "{helpers_path}"; '
                f"probe_payload='{probe_json}'; "
                'validation_runtime_probe_json(){ printf "%s" "$probe_payload"; }; '
                "sleep(){ :; }; "
                "validation_wait_for_canonical_runtime_ready; "
                'printf "%s" "$?"'
            ),
        ],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    assert result.stdout.strip() == "2"


def test_runtime_helpers_ensure_runtime_fails_fast_on_terminal_blocker() -> None:
    helpers_path = REPO_ROOT / "scripts/validation/runtime_helpers.sh"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None
    probe_json = json.dumps(
        {
            "engine": "tee",
            "endpoint_trust_level": "public_cloud",
            "require_trusted_confirmation": True,
            "enable_secure_inference_classifier": True,
            "ta_require_attestation_verification": True,
            "attestation_state": "verified",
            "secure_runtime_ready": False,
            "storage_state": "ready",
            "canonical_validation_blockers": [
                "Secure inference protocol is incompatible with the active TA runtime",
                "secure_runtime.ready must be true",
            ],
            "canonical_validation_ready": False,
        }
    )

    result = subprocess.run(  # noqa: S603
        [
            bash_bin,
            "-lc",
            (
                f'. "{helpers_path}"; '
                "ENSURE_RUNTIME=true; QUIET=true; BASE_URL=http://127.0.0.1:8000; "
                'CONFIRMATION_API_AUTH_TOKEN="test-token"; '
                'BACKEND_LOGFILE="logs/test-runtime.log"; '
                f"probe_payload='{probe_json}'; "
                'validation_runtime_probe_json(){ printf "%s" "$probe_payload"; }; '
                "validation_backend_healthy(){ return 0; }; "
                "validation_show_runtime_probe_failure(){ echo probe-failed; }; "
                "validation_ta_ready(){ echo ta-ready-called; return 1; }; "
                "validation_runtime_note(){ :; }; "
                'validation_ensure_runtime; printf "rc=%s" "$?"'
            ),
        ],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )

    assert "probe-failed" in result.stdout
    assert "ta-ready-called" not in result.stdout
    assert "rc=1" in result.stdout


def test_runtime_helpers_use_repo_venv_python_only() -> None:
    helpers_path = REPO_ROOT / "scripts/validation/runtime_helpers.sh"
    bash_bin = shutil.which("bash")
    ignored_python = str(REPO_ROOT / "missing-python-bin")
    assert bash_bin is not None

    result = subprocess.run(  # noqa: S603
        [
            bash_bin,
            "-lc",
            f'. "{helpers_path}"; validation_python_bin',
        ],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "BACKEND_PYTHON_BIN": ignored_python,
            "VENV_PY": "python3",
        },
    )

    assert result.stdout.strip() == str(REPO_ROOT / ".venv/bin/python3")


def test_runtime_helpers_fail_closed_without_repo_venv(tmp_path) -> None:
    env_helpers_path = REPO_ROOT / "scripts/runtime/env_helpers.sh"
    runtime_helpers_path = REPO_ROOT / "scripts/validation/runtime_helpers.sh"
    validation_lib_path = REPO_ROOT / "scripts/validation/lib"
    copied_env_helpers = tmp_path / "scripts/runtime/env_helpers.sh"
    copied_runtime_helpers = tmp_path / "scripts/validation/runtime_helpers.sh"
    copied_validation_lib = tmp_path / "scripts/validation/lib"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None

    copied_env_helpers.parent.mkdir(parents=True, exist_ok=True)
    copied_runtime_helpers.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(validation_lib_path, copied_validation_lib)
    copied_env_helpers.write_text(env_helpers_path.read_text(encoding="utf-8"), encoding="utf-8")
    copied_runtime_helpers.write_text(
        runtime_helpers_path.read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    result = subprocess.run(  # noqa: S603
        [
            bash_bin,
            "-lc",
            f'. "{copied_runtime_helpers}"; validation_python_bin',
        ],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode != 0
    assert "Run 'make install' to create the repository venv." in result.stderr


def _write_fake_python_dependency_audit_shim(
    path: Path,
    log_path: Path,
    *,
    pip_audit_installed: bool,
) -> None:
    installed_flag = "1" if pip_audit_installed else "0"
    path.write_text(
        textwrap.dedent(
            f"""\
            #!/usr/bin/env bash
            set -eu

            LOGFILE="{log_path}"
            REQUIREMENTS_SNAPSHOT="${{LOGFILE}}.requirements"

            if [ "${{1:-}}" = "scripts/validation/generate_runtime_audit_requirements.py" ]; then
                cat <<'EOF'
            anyio==4.12.1
            fastapi==0.135.1
            httptools==0.6.4
            starlette==0.52.1
            uvicorn==0.41.0
            uvloop==0.22.1
            watchfiles==1.1.1
            websockets==15.0.1
            EOF
                exit 0
            fi

            if [ "${{1:-}}" = "-m" ] && [ "${{2:-}}" = "pip" ] && [ "${{3:-}}" = "check" ]; then
                echo "pip check ok"
                exit 0
            fi

            if [ "${{1:-}}" = "-m" ] && [ "${{2:-}}" = "pip" ] && [ "${{3:-}}" = "show" ]; then
                if [ "${{4:-}}" = "pip-audit" ] && [ "{installed_flag}" = "1" ]; then
                    exit 0
                fi
                exit 1
            fi

            if [ "${{1:-}}" = "-m" ] && [ "${{2:-}}" = "pip_audit" ]; then
                shift 2
                printf '%s\\n' "$*" > "${{LOGFILE}}"
                requirement_file=""
                while [ "$#" -gt 0 ]; do
                    if [ "$1" = "--requirement" ]; then
                        requirement_file="$2"
                        shift 2
                        continue
                    fi
                    shift
                done
                [ -n "${{requirement_file}}" ]
                cp "${{requirement_file}}" "${{REQUIREMENTS_SNAPSHOT}}"
                grep -qx 'fastapi==0.135.1' "${{requirement_file}}"
                grep -qx 'httptools==0.6.4' "${{requirement_file}}"
                grep -qx 'starlette==0.52.1' "${{requirement_file}}"
                grep -qx 'uvicorn==0.41.0' "${{requirement_file}}"
                grep -qx 'uvloop==0.22.1' "${{requirement_file}}"
                grep -qx 'watchfiles==1.1.1' "${{requirement_file}}"
                grep -qx 'websockets==15.0.1' "${{requirement_file}}"
                if grep -q '^Pygments==' "${{requirement_file}}"; then
                    echo "dev dependency leaked into runtime audit" >&2
                    exit 91
                fi
                exit 0
            fi

            echo "unexpected args: $*" >&2
            exit 99
            """
        ),
        encoding="utf-8",
    )
    path.chmod(0o755)


def test_check_python_dependencies_ignores_legacy_python_env_overrides(tmp_path) -> None:
    env_helpers_path = REPO_ROOT / "scripts/runtime/env_helpers.sh"
    script_path = REPO_ROOT / "scripts/validation/check_python_dependencies.sh"
    copied_env_helpers = tmp_path / "scripts/runtime/env_helpers.sh"
    copied_script = tmp_path / "scripts/validation/check_python_dependencies.sh"
    fake_python = tmp_path / ".venv/bin/python3"
    pip_audit_log = tmp_path / "pip-audit.log"
    bash_bin = shutil.which("bash")
    python3_shim = tmp_path / "python-shims" / "python3"
    ignored_python = str(tmp_path / "missing-python-bin")
    assert bash_bin is not None
    copied_env_helpers.parent.mkdir(parents=True, exist_ok=True)
    copied_script.parent.mkdir(parents=True, exist_ok=True)
    fake_python.parent.mkdir(parents=True, exist_ok=True)
    python3_shim.parent.mkdir(parents=True, exist_ok=True)
    copied_env_helpers.write_text(env_helpers_path.read_text(encoding="utf-8"), encoding="utf-8")
    copied_script.write_text(script_path.read_text(encoding="utf-8"), encoding="utf-8")
    _write_fake_python_dependency_audit_shim(
        fake_python,
        pip_audit_log,
        pip_audit_installed=True,
    )
    python3_shim.write_text(
        "#!/bin/sh\necho unexpected-global-python >&2\nexit 97\n",
        encoding="utf-8",
    )
    python3_shim.chmod(0o755)

    result = subprocess.run(  # noqa: S603
        [bash_bin, str(copied_script)],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
        env={
            **os.environ,
            "BACKEND_PYTHON_BIN": ignored_python,
            "VENV_PY": "python3",
            "PATH": f"{python3_shim.parent}:{os.environ['PATH']}",
        },
    )

    assert "--- pip check ---" in result.stdout
    assert "[PASS] pip dependency graph is consistent" in result.stdout
    assert "--- pip-audit (runtime requirements only) ---" in result.stdout
    assert "[PASS] pip-audit (runtime requirements only)" in result.stdout
    assert "unexpected-global-python" not in result.stderr
    pip_audit_args = pip_audit_log.read_text(encoding="utf-8").strip()
    assert pip_audit_args.startswith("--requirement ")
    assert " --no-deps --disable-pip" in pip_audit_args
    requirements_snapshot = pip_audit_log.with_suffix(f"{pip_audit_log.suffix}.requirements")
    requirements_text = requirements_snapshot.read_text(encoding="utf-8")
    assert "fastapi==0.135.1" in requirements_text
    assert "httptools==0.6.4" in requirements_text
    assert "starlette==0.52.1" in requirements_text
    assert "uvicorn==0.41.0" in requirements_text
    assert "uvloop==0.22.1" in requirements_text
    assert "watchfiles==1.1.1" in requirements_text
    assert "websockets==15.0.1" in requirements_text
    assert "Pygments==" not in requirements_text


def test_check_python_dependencies_skips_pip_audit_when_not_installed(tmp_path) -> None:
    env_helpers_path = REPO_ROOT / "scripts/runtime/env_helpers.sh"
    script_path = REPO_ROOT / "scripts/validation/check_python_dependencies.sh"
    copied_env_helpers = tmp_path / "scripts/runtime/env_helpers.sh"
    copied_script = tmp_path / "scripts/validation/check_python_dependencies.sh"
    fake_python = tmp_path / ".venv/bin/python3"
    pip_audit_log = tmp_path / "pip-audit.log"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None

    copied_env_helpers.parent.mkdir(parents=True, exist_ok=True)
    copied_script.parent.mkdir(parents=True, exist_ok=True)
    fake_python.parent.mkdir(parents=True, exist_ok=True)
    copied_env_helpers.write_text(env_helpers_path.read_text(encoding="utf-8"), encoding="utf-8")
    copied_script.write_text(script_path.read_text(encoding="utf-8"), encoding="utf-8")
    _write_fake_python_dependency_audit_shim(
        fake_python,
        pip_audit_log,
        pip_audit_installed=False,
    )

    result = subprocess.run(  # noqa: S603
        [bash_bin, str(copied_script)],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    )

    assert "--- pip check ---" in result.stdout
    assert "[INFO] pip-audit not installed; skipped vulnerability audit" in result.stdout
    assert not pip_audit_log.exists()


def test_check_python_dependencies_fail_closed_without_repo_venv(tmp_path) -> None:
    env_helpers_path = REPO_ROOT / "scripts/runtime/env_helpers.sh"
    script_path = REPO_ROOT / "scripts/validation/check_python_dependencies.sh"
    copied_env_helpers = tmp_path / "scripts/runtime/env_helpers.sh"
    copied_script = tmp_path / "scripts/validation/check_python_dependencies.sh"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None

    copied_env_helpers.parent.mkdir(parents=True, exist_ok=True)
    copied_script.parent.mkdir(parents=True, exist_ok=True)
    copied_env_helpers.write_text(env_helpers_path.read_text(encoding="utf-8"), encoding="utf-8")
    copied_script.write_text(script_path.read_text(encoding="utf-8"), encoding="utf-8")

    result = subprocess.run(  # noqa: S603
        [bash_bin, str(copied_script)],
        cwd=tmp_path,
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode != 0
    assert "Run 'make install' to create the repository venv." in result.stderr


def test_setup_ta_trims_wrapped_paths_and_avoids_whitespace_artifacts(tmp_path) -> None:
    setup_path = REPO_ROOT / "scripts/runtime/setup_ta.sh"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None
    storage_dir = tmp_path / "secure-storage"
    verifier_dir = tmp_path / "secure-verifier"
    wrapped_storage_dir = f" {storage_dir} "
    wrapped_verifier_dir = f" {verifier_dir} "

    result = subprocess.run(  # noqa: S603
        [bash_bin, str(setup_path), wrapped_storage_dir],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
        env={**os.environ, "TA_VERIFIER_DIR": wrapped_verifier_dir},
    )

    assert "Storage directory:" in result.stdout
    assert storage_dir.is_dir()
    assert verifier_dir.is_dir()
    assert (storage_dir / "root_key").is_file()
    assert (verifier_dir / "attest_public.pem").is_file()

    artifact_root = REPO_ROOT / " " / "tmp"
    artifact_storage_dir = artifact_root
    for part in storage_dir.parts[1:-1]:
        artifact_storage_dir /= part
    artifact_storage_dir /= f"{storage_dir.parts[-1]} "

    artifact_verifier_dir = artifact_root
    for part in verifier_dir.parts[1:-1]:
        artifact_verifier_dir /= part
    artifact_verifier_dir /= f"{verifier_dir.parts[-1]} "

    assert not artifact_storage_dir.exists()
    assert not artifact_verifier_dir.exists()
