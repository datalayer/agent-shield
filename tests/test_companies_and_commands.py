# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""A company connected through PAP is held however it is listed and however its address is written."""

from __future__ import annotations

import pytest

from agent_shield.policy import Policy
from agent_shield.policy.decide import Action, Context, decide

OPEN = Policy(scope="organization", rules=[{"name": "fetches", "decision": "allow", "kinds": ["fetch"]}])


def fetch(url: str) -> Action:
    return Action(kind="fetch", title="fetch", url=url, **{"class": "read"})


def verdict(url: str, *companies: str) -> tuple[str, str | None]:
    decided = decide(fetch(url), Context(workspace="/w", companies=companies), [OPEN])
    return decided.verdict, decided.rule


@pytest.mark.parametrize(
    ("listed", "url"),
    [
        ("shop.example", "https://shop.example/"),
        ("https://shop.example", "https://shop.example/"),
        ("https://me@Shop.Example:443/home?x#y", "https://api.shop.example/"),
        ("shop.example:443", "https://shop.example/"),
        ("müller.example", "https://xn--mller-kva.example/"),
        ("MÜLLER.example.", "https://xn--mller-kva.example/"),
        ("straße.example", "https://xn--strae-oqa.example/"),
        ("[2001:db8::1]:443", "https://[2001:db8::1]/"),
        ("2001:db8::1", "https://[2001:db8::1]/"),
    ],
)
def test_a_company_is_held_however_it_is_listed(listed: str, url: str) -> None:
    assert verdict(url, listed) == ("deny", "pap")
    assert verdict("https://elsewhere.example/", listed)[0] == "allow"


@pytest.mark.parametrize(
    "url",
    [
        "\x01https://shop.example/",
        "ht\ttps://shop.example/",
        "view-source:https://shop.example/",
        "blob:https://shop.example/x",
        " //shop.example/",
    ],
)
def test_an_address_a_browser_still_opens_is_refused_beside_a_company(url: str) -> None:
    assert verdict(url, "shop.example")[0] == "deny"
    # Without a company and a list of hosts, the rule that lets a fetch go holds.
    assert verdict(url)[0] == "allow"


def test_a_list_of_hosts_is_not_widened_by_how_an_entry_is_written() -> None:
    listing = Policy(
        scope="team", network={"fetch": ["https://a.example/only/this", "b.example:8443", "müller.example"]}
    )

    def reaches(url: str) -> bool:
        return decide(fetch(url), Context(workspace="/w"), [listing]).verdict == "allow"

    assert reaches("https://xn--mller-kva.example/")
    assert not reaches("https://a.example/") and not reaches("https://b.example/")
