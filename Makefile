PYTHON_BIN := .venv/bin/python3
PIP_BIN := .venv/bin/pip

.PHONY: install build-ta setup-ta start-ta stop-ta status lint format-check typecheck \
	lint-imports \
	test check-code-size check-code-size-incremental check-proof-path \
	validate-control-plane validate-control-plane-live validate-execution-evidence \
	validate-shared-buffer-lineage validate-threat-cases check-shell-scripts \
	check-python-deps check-security check

install:
	python3 -m venv .venv
	$(PIP_BIN) install --upgrade pip
	$(PIP_BIN) install -r backend/requirements.txt -r backend/requirements-dev.txt

build-ta:
	$(MAKE) -C secure_engine mock-ta

setup-ta:
	bash scripts/runtime/setup_ta.sh

start-ta:
	bash scripts/runtime/manage_ta.sh start

stop-ta:
	bash scripts/runtime/manage_ta.sh stop

status:
	bash scripts/runtime/status.sh

lint:
	$(PYTHON_BIN) -m ruff check backend ai_engine scripts

format-check:
	$(PYTHON_BIN) -m ruff format --check backend ai_engine scripts

typecheck:
	$(PYTHON_BIN) -m mypy backend/app ai_engine

lint-imports:
	./.venv/bin/lint-imports

test:
	$(PYTHON_BIN) -m pytest -q

check-code-size:
	$(PYTHON_BIN) scripts/validation/check_code_size_budget.py --all-files

check-code-size-incremental:
	$(PYTHON_BIN) scripts/validation/check_code_size_budget.py

check-proof-path:
	bash scripts/validation/run_proof_path_gate.sh

validate-control-plane:
	bash scripts/validation/validate_control_plane.sh --dry-run --ensure-runtime

validate-control-plane-live:
	bash scripts/validation/run_isolated_validation.sh \
		bash scripts/validation/validate_control_plane.sh --ensure-runtime --stub-ollama

validate-execution-evidence:
	bash scripts/validation/run_isolated_validation.sh \
		bash scripts/validation/validate_execution_evidence.sh --ensure-runtime

validate-shared-buffer-lineage:
	bash scripts/validation/run_isolated_validation.sh \
		bash scripts/validation/validate_shared_buffer_lineage.sh --ensure-runtime

validate-threat-cases:
	bash scripts/validation/run_isolated_validation.sh \
		bash scripts/validation/validate_threat_cases.sh --ensure-runtime

check-shell-scripts:
	bash scripts/validation/check_shell_scripts.sh

check-python-deps:
	bash scripts/validation/check_python_dependencies.sh

check-security: check
	$(MAKE) check-shell-scripts
	$(MAKE) check-python-deps
	$(MAKE) -C secure_engine sanitize
	@if command -v valgrind >/dev/null 2>&1; then \
		$(MAKE) -C secure_engine valgrind-fresh; \
	else \
		echo "[INFO] valgrind not installed; skipped C valgrind sweep"; \
	fi
	$(MAKE) validate-threat-cases
	$(MAKE) validate-control-plane
	$(MAKE) validate-execution-evidence

check:
	$(MAKE) setup-ta
	$(MAKE) -C secure_engine all
	$(MAKE) -C secure_engine test
	$(MAKE) lint
	$(MAKE) format-check
	$(MAKE) typecheck
	$(MAKE) lint-imports
	$(MAKE) check-proof-path
	$(MAKE) test
	$(MAKE) check-code-size
