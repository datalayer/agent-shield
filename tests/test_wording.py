# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The words the package and its documentation use for an agent.

An agent is an agent. One that brings its own harness — Claude Code, Codex,
Copilot and the others of the register — is a native agent, in sentences and
in identifiers alike (a receipt's role is ``native-agent``). The register's
page, which is written from agentspecs, is left alone.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GENERATED_ELSEWHERE = {ROOT / "docs" / "docs" / "harnesses" / "register.mdx"}
SAID = re.compile(r"coding[\s_-]+agents?", re.IGNORECASE)


def _pages() -> list[Path]:
    found = [*sorted((ROOT / "agent_shield").rglob("*.py")), ROOT / "README.md"]
    docs = ROOT / "docs" / "docs"
    if docs.is_dir():
        found += sorted(docs.rglob("*.mdx"))
    return [path for path in found if path not in GENERATED_ELSEWHERE]


def test_there_is_something_to_read() -> None:
    assert len(_pages()) > 50


@pytest.mark.parametrize("path", _pages(), ids=lambda path: str(path.relative_to(ROOT)))
def test_an_agent_is_never_called_a_coding_agent(path: Path) -> None:
    said = [
        f"{number}: {line.strip()[:120]}"
        for number, line in enumerate(path.read_text(encoding="utf8").splitlines(), 1)
        if SAID.search(line)
    ]
    assert not said, "say agent, or native agent for one with its own harness:\n" + "\n".join(said)
