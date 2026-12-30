# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""An approval is bound to one call: whoever asked, whatever was asked, whole."""

from __future__ import annotations

from dataclasses import replace

import pytest

from agent_shield.approvals import (
    ApprovalError,
    Principal,
    ToolRef,
    arguments_digest,
    binding_of,
    canonical,
    checked,
    definition_hash,
)

from .fixtures.approvals_fixture import ANA, BO, SEND, request

BASE = {
    "asker": ANA,
    "run_as": "ana",
    "agent": "agent-1",
    "session": "agent-1:s-1",
    "tool": SEND,
    "arguments": {"to": "bo@example.com", "body": "x" * 600},
    "classes": ("send",),
}


def bound(scope: str = "call", **changes) -> str:
    return binding_of(scope, **{**BASE, **changes})


def test_the_same_call_has_the_same_binding_whatever_the_order_of_its_arguments() -> None:
    assert bound() == bound(arguments={"body": "x" * 600, "to": "bo@example.com"})
    assert len(bound()) == 64


def test_one_character_beyond_the_five_hundredth_is_another_call() -> None:
    assert bound() != bound(arguments={"to": "bo@example.com", "body": "x" * 599 + "y"})
    long = {"to": "bo@example.com", "body": "a" * 100_000}
    assert bound(arguments=long) != bound(arguments={**long, "body": "a" * 99_999 + "b"})
    nested = {"rows": [{"n": 1, "note": "p" * 700}]}
    assert bound(arguments=nested) != bound(arguments={"rows": [{"n": 1, "note": "p" * 699 + "q"}]})


@pytest.mark.parametrize(
    "changes",
    [
        {"tool": replace(SEND, server="chat")},
        {"tool": replace(SEND, server="")},
        {"tool": replace(SEND, name="send_messages")},
        {"tool": replace(SEND, definition=definition_hash({"name": "send_message", "inputSchema": {"x": 1}}))},
        {"asker": BO},
        {"asker": replace(ANA, kind="visitor")},
        {"asker": replace(ANA, account_uid="acme")},
        {"run_as": "acme"},
        {"agent": "agent-2"},
        {"session": "agent-1:s-2"},
        {"arguments": {"to": "bo@example.com"}},
        {"arguments": {"to": ["bo@example.com"], "body": "x" * 600}},
        {"arguments": {"to": "bo@example.com", "body": "x" * 600, "cc": None}},
    ],
    ids=[
        "server",
        "no-server",
        "name",
        "definition",
        "asker",
        "asker-kind",
        "asker-account",
        "run-as",
        "agent",
        "session",
        "fewer-arguments",
        "argument-type",
        "one-more-argument",
    ],
)
def test_anything_that_differs_is_another_binding(changes: dict) -> None:
    assert bound(**changes) != bound()
    assert bound("tool", **changes) != bound("tool") or "arguments" in changes


def test_a_bare_name_does_not_stand_for_a_servers_tool() -> None:
    # `search` of one server never covers another's, nor a tool whose name holds the dot.
    one = ToolRef(name="search", server="docs", definition="d")
    other = ToolRef(name="search", server="web", definition="d")
    dotted = ToolRef(name="docs.search", server="", definition="d")
    assert len({bound(tool=one), bound(tool=other), bound(tool=dotted)}) == 3
    assert one.full_name == dotted.full_name == "docs.search"


def test_a_tool_binding_covers_any_arguments_and_only_the_classes_approved() -> None:
    assert bound("tool") == bound("tool", arguments={"anything": "else"})
    assert bound("tool") != bound("call")
    # Approved when it sent; a call that also deletes is not what was approved.
    assert bound("tool") != bound("tool", classes=("send", "delete"))
    assert bound("tool", classes=("delete", "send")) == bound("tool", classes=("send", "delete", "send"))


@pytest.mark.parametrize(
    ("changes", "named"),
    [
        ({"run_as": ""}, "run as"),
        ({"agent": ""}, "the agent"),
        ({"session": ""}, "the session"),
        ({"tool": ToolRef(name="", server="mail", definition="d")}, "tool's name"),
        ({"tool": ToolRef(name="send_message", server="mail")}, "definition"),
    ],
)
def test_an_approval_bound_to_nothing_is_refused(changes: dict, named: str) -> None:
    with pytest.raises(ApprovalError, match=named):
        bound(**changes)
    with pytest.raises(ApprovalError, match="covers one of"):
        bound("forever")
    with pytest.raises(ApprovalError, match="uid"):
        Principal(uid="")
    with pytest.raises(ApprovalError, match="one of"):
        Principal(uid="x", kind="robot")


def test_arguments_that_are_not_plain_json_are_refused_not_guessed() -> None:
    with pytest.raises(ApprovalError, match="not plain JSON"):
        bound(arguments={"when": object()})
    with pytest.raises(ApprovalError, match="not plain JSON"):
        bound(arguments={"amount": float("nan")})
    assert canonical({"b": 1, "a": "é"}) == '{"a":"é","b":1}'.encode()
    assert arguments_digest(None) == arguments_digest({})


def test_a_request_carries_its_binding_and_shows_no_credential() -> None:
    asked = request(arguments={"to": "bo@example.com", "token": "Bearer abcdefghijklmnopqrstuvwxyz0123456789"})
    assert asked.binding == bound(
        arguments={"to": "bo@example.com", "token": "Bearer abcdefghijklmnopqrstuvwxyz0123456789"}
    )
    assert "abcdefghijklmnopqrstuvwxyz" not in str(asked.arguments)
    assert asked.covers == "this one call of `mail.send_message`"
    assert request("tool").covers == "`mail.send_message`, for the rest of this conversation"
    assert request("tool").to_json()["scope"] == "tool"


def test_a_request_that_is_not_what_it_says_is_refused_by_whoever_keeps_it() -> None:
    asked = request()
    assert checked(asked) is asked
    for forged in (
        replace(asked, tool=replace(SEND, server="chat")),
        replace(asked, asker=BO),
        replace(asked, session="agent-1:s-2"),
        replace(asked, arguments_digest=arguments_digest({"to": "eve@example.com"})),
        replace(asked, scope="tool"),
    ):
        with pytest.raises(ApprovalError, match="binding"):
            checked(forged)
