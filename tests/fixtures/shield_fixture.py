# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The shared cases of what the Shield decides beside the Rules (``shield_cases.json``), read as its inputs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent_shield.approvals import Answerers, ApprovalRequest, Principal

from .approvals_fixture import request

CASES = json.loads((Path(__file__).parent / "shield_cases.json").read_text(encoding="utf-8"))

PEOPLE: dict[str, Principal] = {name: Principal.from_json(raw) for name, raw in CASES["answerers"]["people"].items()}


def asked(name: str, **changes: Any) -> ApprovalRequest:
    """A request of the fixture, by its name: asked by its asker for an agent run as its account."""
    said = CASES["answerers"]["requests"][name]
    return request(asker=PEOPLE[said["asker"]], run_as=said["run_as"], **changes)


def waits_on(name: str) -> Answerers:
    return Answerers.from_json(CASES["answerers"]["requests"][name]["waits_on"])
