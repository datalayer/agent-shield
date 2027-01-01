# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Policy examples: whole layers to start from, each for one scope.

Each example is the rules of one layer (an organization's, a team's, a
person's, an agent's), written as it is kept. The accounting ones are the
accounting case: one always-on Accounting Agent serves a small business, its
owner has every tool and is asked before an entry is posted, the team
*Collaborators* reads invoices and neither drafts nor posts, until the owner
lets the team draft with her approval; what the agent may buy is the
organization's purchasing rule. The agent's own layer narrows what applies to
it whoever talks to it: it never posts.

The shared accounting ones are one agent shared with two teams, each pinned to
its own company (``connectionSettings``): the team works in that company
alone, with five tools, and is asked before an invoice is posted.

Names of tools, clients, providers, environments, skills and hosts are
samples: put yours.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any

from .files import dump_yaml

#: The accounting case's three tools: read an invoice, draft an entry, post one.
READ_INVOICE = "odoo_accounting_get_invoice"
DRAFT_ENTRY = "odoo_accounting_create_draft_journal_entry"
POST_ENTRY = "odoo_accounting_post_journal_entry"

#: The shared accounting case: one company per team, five tools, posting an invoice asked.
COMPANY_A = "Sample Company A"
COMPANY_B = "Sample Company B"
POST_INVOICE = "odoo_accounting_post_invoice"
COMPANY_TOOLS: tuple[str, ...] = (
    "odoo_list_companies",
    "odoo_get_context",
    "odoo_accounting_list_invoices",
    READ_INVOICE,
    POST_INVOICE,
)


def _one_company(company: str) -> dict[str, Any]:
    return {
        "connectionSettings": {"odoo": {"company": company}},
        "toolAllowlist": list(COMPANY_TOOLS),
        "approvalPolicy": {POST_INVOICE: "ask"},
    }


#: The accounting case in time, as a Dogwood set: the tools as Cedar actions (``<server>___<tool>``).
DRAFT_ACTION = f'Datalayer::Action::"odoo___{DRAFT_ENTRY}"'
POST_ACTION = f'Datalayer::Action::"odoo___{POST_ENTRY}"'
#: How many entries the set lets the session post in an hour.
POSTS_AN_HOUR = 10
ACCOUNTING_DOGWOOD = f"""\
@id("everything but posting an entry")
permit (principal, action, resource)
unless {{ action == {POST_ACTION} }};

@id("an entry is posted only once drafted within the hour")
permit (principal, action == {POST_ACTION}, resource)
when temporal {{
    formerly within 1h {DRAFT_ACTION}::response{{
        eventResource: resource,
        output.entryId: context.input.entryId
    }}
}};

@id("at most {POSTS_AN_HOUR} entries posted an hour")
forbid (principal, action == {POST_ACTION}, resource)
when temporal {{
    exists (n: Long).
        (count for (t: Timepoint).
            where (formerly within 1h ({POST_ACTION}::request{{ eventResource: resource }} && tp(t)))) == n
        && n > {POSTS_AN_HOUR}
}};
"""


@dataclass(frozen=True)
class PolicyExample:
    """A layer to start from: its name, whose layer it is, what it does, its rules."""

    name: str
    scope: str
    says: str
    rules: dict[str, Any]

    def document(self) -> str:
        """The example as a file: what it is in comments, then its rules in YAML."""
        whose = _WHOSE[self.scope]
        head = f"# {self.name}: a policy for {whose}.\n# {self.says}\n"
        return head + dump_yaml(copy.deepcopy(self.rules))


#: Whose layer an example is, as its file's first line says it.
_WHOSE = {
    "organization": "an organization",
    "team": "a team",
    "personal": "a person",
    "agent": "an agent, its own layer, under the entity it runs for",
}


_EXAMPLES: tuple[PolicyExample, ...] = (
    PolicyExample(
        "accounting-organization",
        "organization",
        "The accounting case, the owner's side: every tool, and a person is asked before an entry is posted "
        "or anything destructive runs.",
        {"approvalPolicy": {POST_ENTRY: "ask", "destructiveHint": "ask"}},
    ),
    PolicyExample(
        "accounting-collaborators",
        "team",
        "The accounting case, the team Collaborators: its members read invoices, and neither draft nor post.",
        {"approvalPolicy": {READ_INVOICE: "allow"}, "toolDenylist": [DRAFT_ENTRY, POST_ENTRY]},
    ),
    PolicyExample(
        "accounting-collaborators-drafting",
        "team",
        "The accounting case after the owner's grant: Collaborators draft an entry, each one approved; "
        "posting stays refused.",
        {"approvalPolicy": {READ_INVOICE: "allow", DRAFT_ENTRY: "ask"}, "toolDenylist": [POST_ENTRY]},
    ),
    PolicyExample(
        "accounting-company-a",
        "team",
        f"The shared accounting case, the team of {COMPANY_A}: it works in that company alone, lists and reads "
        "its invoices, and a person is asked before one is posted.",
        _one_company(COMPANY_A),
    ),
    PolicyExample(
        "accounting-company-b",
        "team",
        f"The shared accounting case, the team of {COMPANY_B}: it works in that company alone, lists and reads "
        "its invoices, and a person is asked before one is posted.",
        _one_company(COMPANY_B),
    ),
    PolicyExample(
        "purchasing-supplies",
        "organization",
        "Buying supplies: 300 EUR a month for each person, from listed suppliers; within budget nobody is asked, "
        "over budget or from another supplier is refused.",
        {
            "purchasing": {
                "budget": {"amount": 30000, "currency": "EUR", "period": "month", "counted": "person"},
                "suppliers": {"allowed": "listed", "domains": ["supplies.example"]},
                "within_budget": "allow",
                "over_budget": "refuse",
            }
        },
    ),
    PolicyExample(
        "purchasing-ask-owner",
        "organization",
        "Buying with the owner's word: 1,000 EUR a week for the whole organization, any supplier; each purchase "
        "is approved, and over budget the owner is asked.",
        {
            "purchasing": {
                "budget": {"amount": 100000, "currency": "EUR", "period": "week", "counted": "organization"},
                "suppliers": {"allowed": "any"},
                "within_budget": "ask",
                "over_budget": "ask_owner",
            }
        },
    ),
    PolicyExample(
        "organization-governance",
        "organization",
        "An organization's ceiling: which clients, providers and environments, how much a day, how long a sign-in, "
        "which skills, which guards.",
        {
            "allowedClients": ["claude.ai", "vscode"],
            "allowedProviders": ["datalayer"],
            "allowedEnvironments": ["ai-agents-env"],
            "maxCallsPerMinute": 120,
            "maxCreditsPerDay": 500,
            "maxConcurrentSandboxes": 5,
            "sessionMaxHours": 12,
            "approvalPolicy": {"destructiveHint": "ask"},
            "skills": {"deny": ["shell"], "allow": None},
            "guards": {"required": ["pii"], "disabled": []},
        },
    ),
    PolicyExample(
        "team-budget",
        "team",
        "A team under its organization: a smaller day, fewer calls, two sandboxes at once.",
        {"maxCallsPerMinute": 60, "maxCreditsPerDay": 50, "maxConcurrentSandboxes": 2},
    ),
    PolicyExample(
        "personal-careful",
        "personal",
        "A person's own rules, under everything else: asked before anything destructive, one client only.",
        {"approvalPolicy": {"destructiveHint": "ask"}, "allowedClients": ["claude.ai"]},
    ),
    PolicyExample(
        "shield-organization",
        "organization",
        "The Shield for every agent of an organization: what is asked or refused, limits, the hosts fetched, "
        "the MCP servers lent, whose key runs a harness, the firewall's ceiling, rates, who resolves a deferral.",
        {
            "shield": {
                "scope": "organization",
                "rules": [
                    {"name": "delete", "decision": "ask", "classes": ["delete"]},
                    {"name": "send or buy", "decision": "ask", "classes": ["send", "buy"]},
                    {"name": "outside the workspace", "decision": "deny", "where": "outside"},
                ],
                "limits": {
                    "tool_calls": {"soft": 100, "hard": 200},
                    "model_tokens": {"soft": 500000, "hard": 1000000},
                    "spend": {"soft": 2000, "hard": 5000},
                },
                "network": {"fetch": ["*.example.com"]},
                "mcp": {"allow": ["odoo"]},
                "harnesses": {"admit": [], "credentials": "account"},
                "firewall": {"egress": ["*:443"]},
                "rate_limits": {"requests": {"rate": 60, "per": "minute"}},
                "aarm": {"resolvers": ["organization_owner"]},
            }
        },
    ),
    PolicyExample(
        "shield-team",
        "team",
        "The Shield for a team's agents, under its organization's: nothing deleted, nothing sent or bought, "
        "a smaller spend.",
        {
            "shield": {
                "scope": "team",
                "rules": [
                    {"name": "delete", "decision": "deny", "classes": ["delete"]},
                    {"name": "send or buy", "decision": "deny", "classes": ["send", "buy"]},
                ],
                "limits": {"spend": {"soft": 500, "hard": 1000}},
            }
        },
    ),
    PolicyExample(
        "shield-dogwood",
        "organization",
        f"The accounting case in time, in Dogwood: an entry is posted only once the same session drafted it "
        f"within the hour, and at most {POSTS_AN_HOUR} entries are posted an hour.",
        {"shield": {"scope": "organization", "dogwood": {"mode": "enforce", "policies": ACCOUNTING_DOGWOOD}}},
    ),
    PolicyExample(
        "accounting-agent",
        "agent",
        "The Accounting Agent's own layer: it reads invoices, drafts an entry only with a person's approval, "
        "never posts, whoever talks to it; a small spend, and one host fetched.",
        {
            "approvalPolicy": {READ_INVOICE: "allow", DRAFT_ENTRY: "ask"},
            "toolDenylist": [POST_ENTRY],
            "shield": {
                "scope": "session",
                "limits": {"spend": {"soft": 200, "hard": 500}},
                "network": {"fetch": ["books.example.com"]},
            },
        },
    ),
    PolicyExample(
        "agent-read-only",
        "agent",
        "An agent that only reads: its read tools run, nothing else is called, and anything destructive is asked.",
        {
            "toolAllowlist": [READ_INVOICE, "odoo_accounting_list_journals"],
            "approvalPolicy": {
                READ_INVOICE: "allow",
                "odoo_accounting_list_journals": "allow",
                "destructiveHint": "ask",
            },
        },
    ),
)

EXAMPLES: dict[str, PolicyExample] = {example.name: example for example in _EXAMPLES}


def example(name: str) -> PolicyExample:
    """The example of that name, its rules a copy; `KeyError` in a sentence when there is none."""
    found = EXAMPLES.get(name)
    if found is None:
        raise KeyError(f"no policy example {name!r}: {', '.join(EXAMPLES)}")
    return PolicyExample(found.name, found.scope, found.says, copy.deepcopy(found.rules))


__all__ = [
    "ACCOUNTING_DOGWOOD",
    "COMPANY_A",
    "COMPANY_B",
    "COMPANY_TOOLS",
    "DRAFT_ACTION",
    "DRAFT_ENTRY",
    "EXAMPLES",
    "POSTS_AN_HOUR",
    "POST_ACTION",
    "POST_ENTRY",
    "POST_INVOICE",
    "READ_INVOICE",
    "PolicyExample",
    "example",
]
