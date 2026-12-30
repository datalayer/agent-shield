# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Who may answer an approval: a person it waits on, from their own sign-in — never the agent that asked."""

from __future__ import annotations

from dataclasses import replace

import pytest

from agent_shield.approvals import (
    Answerers,
    ApprovalError,
    FileApprovals,
    MemoryApprovals,
    Principal,
    answer_refusal,
    answerers_for,
    who_may_answer,
)

from .fixtures.approvals_fixture import (
    AGENT_TOKEN,
    ANA,
    BO,
    CHANNEL,
    MEMBER,
    MINTED_FOR_AGENT,
    OTHER_OWNER,
    OWNER,
    VISITOR,
    request,
)
from .fixtures.shield_fixture import CASES, PEOPLE, asked, waits_on

#: Ana's own agent, asked in Ana's turn.
OWN = request()
#: An agent run as the organization acme, asked in a member's turn.
ORGANIZATION = request(asker=MEMBER, run_as="acme")


@pytest.mark.parametrize(
    ("caller", "asked", "may", "sentence"),
    [
        (ANA, OWN, True, ""),
        (BO, OWN, False, "waits on somebody else"),
        (OWNER, OWN, False, "waits on somebody else"),
        (VISITOR, OWN, False, "Only a person answers"),
        (CHANNEL, OWN, False, "Only a person answers"),
        (AGENT_TOKEN, OWN, False, "Only a person answers"),
        (MINTED_FOR_AGENT, OWN, False, "A credential an agent holds never answers"),
        (replace(ANA, agent_uid="another-agent"), OWN, False, "A credential an agent holds never answers"),
        (Principal(uid="agent-1", kind="person"), OWN, False, "The agent that asked never answers"),
        (OWNER, ORGANIZATION, True, ""),
        (MEMBER, ORGANIZATION, False, "Nobody approves their own call"),
        (
            Principal(uid="max", kind="person", account_uid="acme", roles=("member",)),
            ORGANIZATION,
            False,
            "somebody else",
        ),
        (OTHER_OWNER, ORGANIZATION, False, "somebody else"),
        (ANA, ORGANIZATION, False, "somebody else"),
        (replace(OWNER, agent_uid="agent-1"), ORGANIZATION, False, "A credential an agent holds"),
        (replace(OWNER, kind="agent"), ORGANIZATION, False, "Only a person answers"),
    ],
    ids=[
        "the person asked",
        "another person",
        "an owner of an organization that is not the agent's",
        "a visitor",
        "a channel",
        "the agent's own token",
        "the launcher's token minted for the agent",
        "a token minted for any agent",
        "the agent under a person's kind",
        "an owner of the organization",
        "the member whose call it is",
        "another member",
        "an owner of another organization",
        "a person outside the organization",
        "an owner through a token minted for the agent",
        "an owner's agent",
    ],
)
def test_the_table(caller: Principal, asked, may: bool, sentence: str) -> None:
    assert who_may_answer(asked, caller) is may
    refusal = answer_refusal(asked, caller)
    assert (refusal is None) is may
    if refusal is not None:
        assert sentence in refusal and refusal.endswith(".")


ANSWERERS = CASES["answerers"]


@pytest.mark.parametrize("case", ANSWERERS["cases"], ids=lambda case: f"{case['caller']} on {case['request']}")
def test_the_shared_table(case: dict) -> None:
    """The cases the TypeScript package is held to as well: an organization's owners and admins, nobody else."""
    request_, caller = asked(case["request"]), PEOPLE[case["caller"]]
    assert request_.answerers == waits_on(case["request"])
    refusal = answer_refusal(request_, caller)
    assert who_may_answer(request_, caller) is case["may"]
    assert (refusal is None) is case["may"]
    if refusal is not None:
        assert case["sentence"] in refusal and refusal.endswith(".")


@pytest.mark.parametrize("case", ANSWERERS["refused"], ids=lambda case: str(case["answerers"]))
def test_a_list_of_answerers_beyond_the_rule_is_refused(case: dict) -> None:
    with pytest.raises(ApprovalError, match=case["sentence"]):
        asked(case["request"], answerers=Answerers.from_json(case["answerers"]))


@pytest.mark.parametrize("case", ANSWERERS["narrowed"], ids=lambda case: str(case["answerers"]["roles"]))
def test_a_policy_narrows_an_organizations_approval_within_its_owners_and_admins(case: dict) -> None:
    narrowed = asked(case["request"], answerers=Answerers.from_json(case["answerers"]))
    assert all(who_may_answer(narrowed, PEOPLE[name]) for name in case["may"])
    assert not any(who_may_answer(narrowed, PEOPLE[name]) for name in case["may_not"])


def test_an_ordinary_member_never_answers_whatever_the_request_says() -> None:
    """A request that reached a store before the rule, or was forged since: the role is read again at the answer."""
    forged = replace(
        asked("organization"),
        answerers=Answerers(roles=(("acme", "organization_member"), ("acme", "member")), excludes_asker=True),
    )
    for name in ("max", "sam"):
        assert answer_refusal(forged, PEOPLE[name]) == "This approval waits on somebody else."
    assert ANSWERERS["roles"] == ["organization_owner", "organization_admin"]


def test_an_owner_never_approves_their_own_call() -> None:
    asked = request(asker=OWNER, run_as="acme")
    assert not who_may_answer(asked, OWNER)
    second = Principal(uid="omar", kind="person", account_uid="acme", roles=("organization_owner",))
    assert who_may_answer(asked, second)


def test_an_agent_run_as_another_persons_account_asks_that_person() -> None:
    # Bo's turn (a mention) on an agent run as Ana's account: Ana answers, never Bo.
    asked = request(asker=BO, run_as="ana")
    assert asked.answerers == Answerers(
        people=("ana",), roles=(("ana", "organization_owner"), ("ana", "organization_admin")), excludes_asker=True
    )
    assert who_may_answer(asked, ANA) and not who_may_answer(asked, BO)


def test_who_is_asked_is_decided_from_the_identities() -> None:
    assert answerers_for(ANA, "ana") == Answerers(people=("ana",))
    assert answerers_for(MEMBER, "acme").excludes_asker
    # A turn that is nobody's own has nobody to ask on a person's own agent.
    for nobody in (VISITOR, CHANNEL, replace(ANA, agent_uid="agent-1")):
        assert answerers_for(nobody, nobody.uid) == Answerers()
    with pytest.raises(ApprovalError, match="no person to ask"):
        request(asker=VISITOR, run_as="v-1")
    # A visitor's turn on an organization's agent waits on its owners.
    assert who_may_answer(request(asker=VISITOR, run_as="acme"), OWNER)


def test_the_asker_cannot_write_its_own_list_of_answerers() -> None:
    with pytest.raises(ApprovalError, match="asks that person, and nobody else"):
        request(answerers=Answerers(people=("ana", "eve")))
    with pytest.raises(ApprovalError, match="asks that person, and nobody else"):
        request(answerers=Answerers(roles=(("ana", "anybody"),)))
    with pytest.raises(ApprovalError, match="never on the asker"):
        request(asker=MEMBER, run_as="acme", answerers=Answerers(people=("mia",)))
    with pytest.raises(ApprovalError, match="never on the asker"):
        request(
            asker=MEMBER,
            run_as="acme",
            answerers=Answerers(roles=(("globex", "organization_owner"),), excludes_asker=True),
        )
    with pytest.raises(ApprovalError, match="no person to ask"):
        request(answerers=Answerers())
    # A policy's named resolvers narrow an organization's approval to its owners, and the rule still holds.
    narrowed = request(
        asker=MEMBER, run_as="acme", answerers=Answerers(roles=(("acme", "organization_owner"),), excludes_asker=True)
    )
    admin = Principal(uid="adam", kind="person", account_uid="acme", roles=("organization_admin",))
    assert who_may_answer(narrowed, OWNER) and not who_may_answer(narrowed, admin)
    assert not who_may_answer(narrowed, replace(OWNER, agent_uid="agent-1"))
    # Any other role is no answerer of an organization's: a security role, an ordinary member.
    for role in ("security", "organization_member"):
        with pytest.raises(ApprovalError, match="its owners and admins"):
            request(asker=MEMBER, run_as="acme", answerers=Answerers(roles=(("acme", role),), excludes_asker=True))


def test_an_organizations_approval_names_no_person_outside_it(tmp_path) -> None:
    eve = Principal(uid="eve", kind="person", account_uid="eve")
    for people in (("eve",), ("acme", "eve"), ("mia",)):
        with pytest.raises(ApprovalError, match="names nobody but that account"):
            request(asker=MEMBER, run_as="acme", answerers=Answerers(people=people, excludes_asker=True))
        with pytest.raises(ApprovalError, match="names nobody but that account"):
            request(
                asker=MEMBER,
                run_as="acme",
                answerers=Answerers(people=people, roles=(("acme", "organization_owner"),), excludes_asker=True),
            )
    # A request forged after it was made is refused by every store it is handed to.
    forged = replace(request(asker=MEMBER, run_as="acme"), answerers=Answerers(people=("eve",), excludes_asker=True))
    for store in (MemoryApprovals(), FileApprovals(tmp_path / "approvals")):
        with pytest.raises(ApprovalError, match="names nobody but that account"):
            store.create(forged)
    assert not who_may_answer(request(asker=MEMBER, run_as="acme"), eve)
    # The account itself is the one person an approval for another account may name.
    theirs = request(asker=BO, run_as="ana", answerers=Answerers(people=("ana",), excludes_asker=True))
    assert who_may_answer(theirs, ANA) and not who_may_answer(theirs, BO) and not who_may_answer(theirs, eve)


def test_an_agent_asks_nobody_for_itself_and_gets_no_standing_approval() -> None:
    with pytest.raises(ApprovalError, match="asks nobody for itself"):
        request(asker=Principal(uid="agent-1", kind="agent", account_uid="acme"), run_as="acme")
    another = Principal(uid="agent-2", kind="agent", account_uid="globex")
    assert request(asker=another, run_as="acme").scope == "call"
    with pytest.raises(ApprovalError, match="no standing approval"):
        request("tool", asker=another, run_as="acme")
    with pytest.raises(ApprovalError, match="no standing approval"):
        request("tool", asker=VISITOR, run_as="acme")
