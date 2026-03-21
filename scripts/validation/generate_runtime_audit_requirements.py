#!/usr/bin/env python3
from __future__ import annotations

import sys
from collections import deque
from collections.abc import Iterable
from importlib import metadata
from pathlib import Path

from packaging.requirements import Requirement


def normalize_distribution_name(name: str) -> str:
    return name.lower().replace("_", "-").replace(".", "-")


def normalize_extra_name(name: str) -> str:
    return name.lower()


def _load_runtime_roots(
    requirements_path: Path,
) -> list[tuple[str, frozenset[str]]]:
    roots: list[tuple[str, frozenset[str]]] = []
    for raw_line in requirements_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        requirement = Requirement(line)
        roots.append(
            (
                normalize_distribution_name(requirement.name),
                frozenset(normalize_extra_name(extra) for extra in requirement.extras),
            )
        )
    return roots


def _marker_matches(requirement: Requirement, active_extras: frozenset[str]) -> bool:
    if requirement.marker is None:
        return True
    if requirement.marker.evaluate():
        return True
    return any(requirement.marker.evaluate({"extra": extra}) for extra in active_extras)


def _installed_distributions_by_name(
    distributions: Iterable[metadata.Distribution],
) -> dict[str, metadata.Distribution]:
    installed: dict[str, metadata.Distribution] = {}
    for dist in distributions:
        name = dist.metadata.get("Name")
        if not name:
            continue
        installed[normalize_distribution_name(name)] = dist
    return installed


def build_runtime_audit_requirements(
    requirements_path: Path,
    distributions: Iterable[metadata.Distribution] | None = None,
) -> list[tuple[str, str]]:
    installed = _installed_distributions_by_name(
        metadata.distributions() if distributions is None else distributions
    )
    resolved: list[tuple[str, str]] = []
    resolved_names: set[str] = set()
    seen_states: set[tuple[str, frozenset[str]]] = set()
    pending = deque(_load_runtime_roots(requirements_path))

    while pending:
        name, active_extras = pending.popleft()
        state = (name, active_extras)
        if state in seen_states:
            continue
        seen_states.add(state)

        dist = installed.get(name)
        if dist is None:
            raise SystemExit(f"missing installed runtime dependency: {name}")
        if name not in resolved_names:
            display_name = dist.metadata.get("Name", name)
            resolved.append((display_name, dist.version))
            resolved_names.add(name)

        for raw_dependency in dist.requires or ():
            dependency = Requirement(raw_dependency)
            if not _marker_matches(dependency, active_extras):
                continue
            pending.append(
                (
                    normalize_distribution_name(dependency.name),
                    frozenset(normalize_extra_name(extra) for extra in dependency.extras),
                )
            )

    return sorted(resolved, key=lambda item: item[0].lower())


def main(argv: list[str]) -> int:
    requirements_path = Path(argv[1])
    for name, version in build_runtime_audit_requirements(requirements_path):
        sys.stdout.write(f"{name}=={version}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
