from __future__ import annotations

import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_module():
    module_path = REPO_ROOT / "scripts/validation/generate_runtime_audit_requirements.py"
    spec = importlib.util.spec_from_file_location(
        "generate_runtime_audit_requirements",
        module_path,
    )
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _FakeDistribution:
    def __init__(
        self,
        name: str,
        version: str,
        *,
        requires: list[str] | None = None,
    ) -> None:
        self.metadata = {"Name": name}
        self.version = version
        self.requires = requires


def test_runtime_audit_requirements_include_runtime_extras_closure(tmp_path) -> None:
    module = _load_module()
    requirements_path = tmp_path / "requirements.txt"
    requirements_path.write_text("uvicorn[standard]==0.41.0\n", encoding="utf-8")
    distributions = [
        _FakeDistribution(
            "uvicorn",
            "0.41.0",
            requires=[
                "click>=7.0",
                "h11>=0.8",
                "colorama>=0.4; (sys_platform == 'win32') and extra == 'standard'",
                "httptools>=0.6.3; extra == 'standard'",
                "python-dotenv>=0.13; extra == 'standard'",
                "pyyaml>=5.1; extra == 'standard'",
                (
                    "uvloop>=0.15.1; "
                    "(sys_platform != 'win32' and "
                    "(sys_platform != 'cygwin' and "
                    "platform_python_implementation != 'PyPy')) and "
                    "extra == 'standard'"
                ),
                "watchfiles>=0.20; extra == 'standard'",
                "websockets>=10.4; extra == 'standard'",
            ],
        ),
        _FakeDistribution("click", "8.3.0"),
        _FakeDistribution("h11", "0.16.0"),
        _FakeDistribution("httptools", "0.6.4"),
        _FakeDistribution("python-dotenv", "1.2.2"),
        _FakeDistribution("PyYAML", "6.0.3"),
        _FakeDistribution("uvloop", "0.22.1"),
        _FakeDistribution("watchfiles", "1.1.1"),
        _FakeDistribution("websockets", "15.0.1"),
        _FakeDistribution("Pygments", "2.19.2"),
    ]

    resolved = module.build_runtime_audit_requirements(requirements_path, distributions)
    resolved_names = {name for name, _ in resolved}

    assert resolved_names == {
        "click",
        "h11",
        "httptools",
        "python-dotenv",
        "PyYAML",
        "uvicorn",
        "uvloop",
        "watchfiles",
        "websockets",
    }


def test_runtime_audit_requirements_propagate_dependency_extras(tmp_path) -> None:
    module = _load_module()
    requirements_path = tmp_path / "requirements.txt"
    requirements_path.write_text("parent[cli]==1.0\n", encoding="utf-8")
    distributions = [
        _FakeDistribution(
            "parent",
            "1.0",
            requires=["child[ws]>=2; extra == 'cli'"],
        ),
        _FakeDistribution(
            "child",
            "2.0",
            requires=["websockets>=10.4; extra == 'ws'"],
        ),
        _FakeDistribution("websockets", "15.0.1"),
    ]

    resolved = module.build_runtime_audit_requirements(requirements_path, distributions)

    assert [name for name, _ in resolved] == ["child", "parent", "websockets"]
