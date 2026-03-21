#!/usr/bin/env python3
"""Enforce incremental code-size budgets for production files."""

from __future__ import annotations

import argparse
import ast
import fnmatch
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
EXEMPTIONS_PATH = REPO_ROOT / "scripts/validation/code_size_exemptions.json"

PYTHON_PRODUCTION_PREFIXES = (
    Path("backend/app"),
    Path("ai_engine"),
    Path("scripts/runtime"),
    Path("scripts/validation"),
)
C_PRODUCTION_PREFIXES = (Path("secure_engine/src"),)
SHELL_PRODUCTION_PREFIXES = (
    Path("scripts/runtime"),
    Path("scripts/validation"),
)


@dataclass(frozen=True)
class Change:
    status: str
    path: Path


@dataclass(frozen=True)
class Budget:
    file_warn: int
    file_limit: int
    function_warn: int | None = None
    function_limit: int | None = None


@dataclass(frozen=True)
class Exemption:
    path: str
    owner: str
    reason: str
    expires_on: str | None


@dataclass(frozen=True)
class FileBudgetResult:
    path: Path
    kind: str
    line_count: int
    warnings: tuple[str, ...]
    errors: tuple[str, ...]


BUDGETS = {
    "python": Budget(file_warn=500, file_limit=700, function_warn=80, function_limit=120),
    "c": Budget(file_warn=800, file_limit=1200, function_warn=100, function_limit=150),
    "shell": Budget(file_warn=250, file_limit=350),
}


def _run_git(*args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def _parse_porcelain_line(line: str) -> Change | None:
    if not line:
        return None
    status_pair = line[:2]
    raw_path = line[3:]
    if " -> " in raw_path:
        _, raw_path = raw_path.split(" -> ", 1)
    if status_pair == "??":
        status = "A"
    else:
        status = status_pair[0] if status_pair[0] != " " else status_pair[1]
    if status in {" ", "D"}:
        return None
    return Change(status=status, path=Path(raw_path))


def _parse_name_status_line(line: str) -> Change | None:
    if not line:
        return None
    parts = line.split("\t")
    status = parts[0][0]
    raw_path = parts[-1]
    if status == "D":
        return None
    return Change(status=status, path=Path(raw_path))


def _load_changed_paths(staged: bool) -> list[Path]:
    if staged:
        output = _run_git("diff", "--cached", "--name-status", "--find-renames")
        parser = _parse_name_status_line
    else:
        output = _run_git("status", "--porcelain=v1", "--untracked-files=normal")
        parser = _parse_porcelain_line
    changed_paths: list[Path] = []
    for line in output.splitlines():
        change = parser(line)
        if change is None:
            continue
        if (REPO_ROOT / change.path).is_file():
            changed_paths.append(change.path)
    return changed_paths


def _load_all_tracked_paths() -> list[Path]:
    output = _run_git("ls-files")
    return [Path(line) for line in output.splitlines() if line and (REPO_ROOT / line).is_file()]


def _load_exemptions(disabled: bool) -> list[Exemption]:
    if disabled or not EXEMPTIONS_PATH.exists():
        return []
    raw = json.loads(EXEMPTIONS_PATH.read_text(encoding="utf-8"))
    exemptions: list[Exemption] = []
    for entry in raw:
        exemptions.append(
            Exemption(
                path=entry["path"],
                owner=entry["owner"],
                reason=entry["reason"],
                expires_on=entry.get("expires_on"),
            )
        )
    return exemptions


def _classify_path(path: Path) -> str | None:
    if path.suffix == ".py" and any(
        path.is_relative_to(prefix) for prefix in PYTHON_PRODUCTION_PREFIXES
    ):
        return "python"
    if path.suffix in {".c", ".h"} and any(
        path.is_relative_to(prefix) for prefix in C_PRODUCTION_PREFIXES
    ):
        return "c"
    if path.suffix == ".sh" and any(
        path.is_relative_to(prefix) for prefix in SHELL_PRODUCTION_PREFIXES
    ):
        return "shell"
    return None


def _is_exempt(path: Path, exemptions: list[Exemption]) -> bool:
    path_text = path.as_posix()
    return any(fnmatch.fnmatch(path_text, exemption.path) for exemption in exemptions)


def _python_function_spans(path: Path) -> list[tuple[str, int]]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    spans: list[tuple[str, int]] = []

    class Visitor(ast.NodeVisitor):
        def __init__(self) -> None:
            self.scope: list[str] = []

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            self.scope.append(node.name)
            self.generic_visit(node)
            self.scope.pop()

        def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
            qualified_name = ".".join([*self.scope, node.name])
            spans.append((qualified_name, node.end_lineno - node.lineno + 1))
            self.scope.append(node.name)
            self.generic_visit(node)
            self.scope.pop()

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            self._visit_function(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            self._visit_function(node)

    Visitor().visit(tree)
    return spans


def _extract_c_function_name(signature: str) -> str | None:
    normalized = " ".join(signature.replace("{", " { ").split())
    if not normalized.endswith("{"):
        return None
    head = normalized[:-1].strip()
    if "=" in head or ";" in head:
        return None
    if "(" not in head or ")" not in head:
        return None
    tokens = head.split("(", 1)[0].split()
    if not tokens:
        return None
    candidate = tokens[-1]
    if candidate in {"if", "for", "while", "switch"}:
        return None
    return candidate


def _c_function_spans(path: Path) -> list[tuple[str, int]]:
    spans: list[tuple[str, int]] = []
    lines = path.read_text(encoding="utf-8").splitlines()
    brace_depth = 0
    candidate_start: int | None = None
    candidate_lines: list[str] = []
    active_name: str | None = None
    active_start = 0

    for index, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if active_name is None and brace_depth == 0:
            if candidate_start is None:
                if stripped and not stripped.startswith(("#", "//", "/*", "*")) and "(" in stripped:
                    candidate_start = index
                    candidate_lines = [stripped]
            else:
                candidate_lines.append(stripped)
            if candidate_start is not None:
                signature = " ".join(part for part in candidate_lines if part)
                if ";" in stripped and "{" not in stripped:
                    candidate_start = None
                    candidate_lines = []
                elif "{" in stripped:
                    name = _extract_c_function_name(signature)
                    if name is None:
                        candidate_start = None
                        candidate_lines = []
                    else:
                        active_name = name
                        active_start = candidate_start
                        candidate_start = None
                        candidate_lines = []
        brace_depth += raw_line.count("{") - raw_line.count("}")
        if active_name is not None and brace_depth == 0:
            spans.append((active_name, index - active_start + 1))
            active_name = None
    return spans


def _measure_functions(path: Path, kind: str) -> list[tuple[str, int]]:
    if kind == "python":
        return _python_function_spans(path)
    if kind == "c":
        return _c_function_spans(path)
    return []


def _evaluate_path(path: Path, kind: str) -> FileBudgetResult:
    budget = BUDGETS[kind]
    line_count = len((REPO_ROOT / path).read_text(encoding="utf-8").splitlines())
    warnings: list[str] = []
    errors: list[str] = []
    if line_count > budget.file_limit:
        errors.append(
            f"{path.as_posix()}: {line_count} lines exceed {kind} file limit {budget.file_limit}"
        )
    elif line_count > budget.file_warn:
        warnings.append(
            f"{path.as_posix()}: {line_count} lines exceed {kind} file warning {budget.file_warn}"
        )
    for name, span in _measure_functions(REPO_ROOT / path, kind):
        if budget.function_limit is not None and span > budget.function_limit:
            errors.append(
                f"{path.as_posix()}::{name} spans {span} lines and exceeds "
                f"{kind} function limit {budget.function_limit}"
            )
        elif budget.function_warn is not None and span > budget.function_warn:
            warnings.append(
                f"{path.as_posix()}::{name} spans {span} lines and exceeds "
                f"{kind} function warning {budget.function_warn}"
            )
    return FileBudgetResult(
        path=path,
        kind=kind,
        line_count=line_count,
        warnings=tuple(warnings),
        errors=tuple(errors),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--all-files",
        action="store_true",
        help="check all tracked production files",
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="check staged changes instead of worktree changes",
    )
    parser.add_argument("--no-exemptions", action="store_true", help="ignore exemption manifest")
    args = parser.parse_args(argv)

    exemptions = _load_exemptions(disabled=args.no_exemptions)
    candidate_paths = (
        _load_all_tracked_paths() if args.all_files else _load_changed_paths(staged=args.staged)
    )
    production_paths = [
        path
        for path in sorted(set(candidate_paths))
        if _classify_path(path) is not None and not _is_exempt(path, exemptions)
    ]
    if not production_paths:
        sys.stdout.write("code-size gate: no relevant production files detected\n")
        return 0

    warnings: list[str] = []
    errors: list[str] = []
    for path in production_paths:
        kind = _classify_path(path)
        assert kind is not None
        result = _evaluate_path(path, kind)
        warnings.extend(result.warnings)
        errors.extend(result.errors)

    if warnings:
        sys.stdout.write("code-size gate: WARN\n")
        for warning in warnings:
            sys.stdout.write(f"- {warning}\n")
    if errors:
        sys.stderr.write("code-size gate: FAILED\n")
        for error in errors:
            sys.stderr.write(f"- {error}\n")
        return 1

    sys.stdout.write("code-size gate: OK\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
