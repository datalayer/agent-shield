# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The Shield is a leaf: it imports no host, no agent framework, no web framework — and stays cheap to import."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parents[1] / "agent_shield"

#: What the Shield never imports: its hosts, and what they are built on.
FORBIDDEN = ("agent_runtimes", "pydantic_ai", "fastapi", "starlette", "agent_teams", "agent_codemode", "agent_skills")

#: The modules a host imports to decide a call.
DECISION_MODULES = (
    "agent_shield.vocabulary",
    "agent_shield.rules",
    "agent_shield.rules.bridge",
    "agent_shield.rules.session",
    "agent_shield.rules.advance",
    "agent_shield.rules.switches",
    "agent_shield.approvals",
    "agent_shield.host",
    "agent_shield.decision",
)


def _imported(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.add(node.module.split(".")[0])
    return found


def test_no_module_of_the_package_names_a_host_or_its_frameworks() -> None:
    offenders = {
        str(path.relative_to(PACKAGE)): sorted(_imported(path) & set(FORBIDDEN))
        for path in sorted(PACKAGE.rglob("*.py"))
        if _imported(path) & set(FORBIDDEN)
    }
    assert offenders == {}


def _modules_after(statement: str) -> list[str]:
    code = f"import sys, json\n{statement}\nprint(json.dumps(sorted(sys.modules)))"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_deciding_a_call_loads_no_host_and_no_framework() -> None:
    loaded = _modules_after("\n".join(f"import {module}" for module in DECISION_MODULES))
    roots = {name.split(".")[0] for name in loaded}
    assert roots & set(FORBIDDEN) == set()
    # Nor the command line, the ACP SDK or an HTTP client: a decision needs none of them.
    assert roots & {"typer", "click", "acp", "aiohttp", "httpx", "websockets"} == set()


def test_importing_the_package_imports_nothing_of_it() -> None:
    loaded = _modules_after("import agent_shield")
    assert [name for name in loaded if name.startswith("agent_shield.")] == ["agent_shield.__version__"]


@pytest.mark.parametrize(
    ("module", "absent"),
    [
        ("agent_shield.vocabulary", ("pydantic", "agent_shield.policy")),
        ("agent_shield.rules", ("pydantic", "agent_shield.policy", "agent_shield.aarm", "cryptography")),
        ("agent_shield.approvals", ("pydantic", "agent_shield.policy", "agent_shield.aarm", "cryptography")),
        ("agent_shield.host", ("pydantic", "agent_shield.policy", "agent_shield.aarm", "agent_shield.decision")),
        ("agent_shield.decision", ("cryptography", "typer", "acp")),
    ],
)
def test_each_part_loads_only_what_it_needs(module: str, absent: tuple[str, ...]) -> None:
    loaded = set(_modules_after(f"import {module}"))
    assert [name for name in absent if name in loaded] == []


def test_the_plugin_that_lists_the_command_imports_no_decision_module() -> None:
    loaded = set(_modules_after("import agent_shield.reactor_extension"))
    assert [name for name in (*DECISION_MODULES, "agent_shield.policy", "agent_shield.aarm") if name in loaded] == []
