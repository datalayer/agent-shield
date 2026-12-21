# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""`agent-shield policies`: the policies of the people, teams, organizations and agents the caller reaches.

A policy is kept per subject, as a layer: an organization's, a team's, the
caller's own, an agent's own. Each only narrows what is above it. An agent
runs for one entity (a team, an organization or a person): that entity's
layers apply, then the agent's own, which only narrows. The commands list the
layers the signed-in person may read, show one, assign a whole document (an
example or a file) to a subject, change one rule or one tool's word, set the
organization's purchasing rule, pin the one Odoo company a layer works in, and
remove a layer. Every change is shown
before it is kept, and replaces the version that was read.

A person's own layer is theirs alone to write. What an organization decides
for one person is said by the team they are in: a team is as small as needed.
An agent's layer is written by the agent's owner: `--agent UID` names the
agent, and IAM decides who may write it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import typer
import yaml

from agent_shield.policy import edited_rules, layer_tools, minor_digits, parse_amount
from agent_shield.policy.connections import is_setting_id
from agent_shield.policy.examples import EXAMPLES, example
from agent_shield.saas.layers import (
    AGENT,
    ORGANIZATION,
    PERSONAL,
    RULE_SAYS,
    RULES,
    TEAM,
    Layer,
    LayerRefused,
    Layers,
    LayersUnavailable,
    Subject,
    checked,
    credentials,
)

policies_app = typer.Typer(
    name="policies",
    help=(
        "The policies of the people, teams, organizations and agents you reach on Datalayer: list them, show one, "
        "assign a document, change a rule or a tool, set purchasing, remove one; and examples to start from."
    ),
    short_help="Policies per person, team, organization and agent on Datalayer.",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)
examples_app = typer.Typer(
    name="examples",
    help="Policy examples: list them, show one, create their files.",
    no_args_is_help=True,
    pretty_exceptions_show_locals=False,
)
policies_app.add_typer(examples_app)

IamUrl = typer.Option("", "--iam-url", help="Where IAM is. Default: DATALAYER_IAM_URL, then the Datalayer CLI's.")
Me = typer.Option(False, "--me", help="Your own layer.")
Org = typer.Option("", "--org", help="An organization of yours, by handle or uid.")
Team = typer.Option("", "--team", help="A team of yours, by handle or uid (with --org when two share a handle).")
Agent = typer.Option("", "--agent", help="An agent, by uid: its own layer, which its owner writes.")
Yes = typer.Option(False, "--yes", "-y", help="Keep the change without asking.")
DryRun = typer.Option(False, "--dry-run", help="Show the change and keep nothing.")


def say(text: str) -> None:
    typer.echo(text, err=True)


def refuse(text: str, code: int = 2) -> None:
    say(f"agent-shield: {text}")
    raise typer.Exit(code)


def _layers(iam_url: str) -> Layers:
    try:
        return Layers(*credentials(iam_url))
    except LayerRefused as refused:
        refuse(str(refused))
    raise AssertionError  # pragma: no cover


def _subjects(layers: Layers) -> list[Subject]:
    try:
        return layers.subjects()
    except LayersUnavailable as unavailable:
        refuse(str(unavailable), 1)
    return []  # pragma: no cover


def _named(subjects: list[Subject], scope: str, word: str, organization: str = "") -> Subject:
    found = [s for s in subjects if s.scope == scope and word in (s.uid, s.handle)]
    if scope == TEAM and organization:
        owners = {s.uid for s in subjects if s.scope == ORGANIZATION and organization in (s.uid, s.handle)}
        found = [s for s in found if s.organization_uid in owners]
    if not found:
        refuse(f"you are in no {scope} {word!r}: `policies ls` lists the ones you reach")
    if len(found) > 1:
        refuse(f"more than one team {word!r}: say which organization with --org")
    return found[0]


def _target(layers: Layers, me: bool, org: str, team: str, agent: str) -> Subject:
    """The one subject the options name: --me, --org, --team (which --org may narrow), or --agent."""
    if agent:
        if me or org or team:
            refuse("--agent is the agent's own layer: it goes with none of --me, --org or --team")
        # The agents a person reaches are not memberships: the agent is named by its uid, and IAM decides.
        return Subject(AGENT, agent)
    if me and (org or team):
        refuse("--me is your own layer: it goes with neither --org nor --team")
    if not (me or org or team):
        refuse("say whose policy: --me, --org, --team or --agent")
    subjects = _subjects(layers)
    if me:
        return subjects[0]
    if team:
        return _named(subjects, TEAM, team, org)
    return _named(subjects, ORGANIZATION, org)


def _read(layers: Layers, subject: Subject) -> Layer:
    try:
        return layers.read(subject)
    except LayersUnavailable as unavailable:
        refuse(str(unavailable), 1)
    raise AssertionError  # pragma: no cover


def _whose(subject: Subject) -> str:
    return "your own layer" if subject.scope == PERSONAL else f"the {subject.scope} {subject.label}"


def _target_of(layers: Layers, me: bool, org: str, team: str, agent: str) -> Layer:
    return _read(layers, _target(layers, me, org, team, agent))


def _yaml(rules: Any) -> str:
    return (
        yaml.safe_dump(rules, sort_keys=False, allow_unicode=True).rstrip()
        if rules
        else "(no rule: it narrows nothing)"
    )


def _keep(layers: Layers, layer: Layer, rules: dict[str, Any], *, yes: bool, dry_run: bool) -> None:
    """Show what changes for the layer, ask, then keep `rules` as the whole of it."""
    subject = layer.subject
    try:
        rules = checked(rules, subject.scope)
    except LayerRefused as refused:
        refuse(str(refused))
    if rules == layer.rules:
        say(f"{_whose(subject)} already says that: nothing to change")
        return
    for key in sorted({*rules, *layer.rules}):
        before, after = layer.rules.get(key), rules.get(key)
        if before == after:
            continue
        mark = "+" if before is None else "-" if after is None else "~"
        say(
            f"{mark} {key}: {json.dumps(before)} -> {json.dumps(after)}"
            if mark == "~"
            else f"{mark} {key}: {json.dumps(after if after is not None else before)}"
        )
    if dry_run:
        say(f"dry run: {_whose(subject)} is left as it was")
        return
    # An agent's layer is its owner's to write, and no membership says who that is: IAM decides.
    if subject.scope != AGENT and not subject.writes:
        say(f"your roles in {subject.label} do not say you may write its policy: IAM decides")
    if not yes and not typer.confirm(f"Keep this as {_whose(subject)}?", err=True):
        refuse("nothing was changed", 1)
    try:
        if rules:
            version = layers.write(subject, rules, replaces=layer.version)
            say(f"kept: {_whose(subject)}, version {version}")
        else:
            layers.remove(subject, replaces=layer.version)
            say(f"removed: {_whose(subject)} holds no rule, so it narrows nothing")
    except (LayersUnavailable, LayerRefused) as failure:
        refuse(str(failure), 1)


def _value(word: str) -> Any:
    """A rule's value as typed: `@file` reads YAML or JSON, a comma makes a list, the rest is YAML."""
    if word.startswith("@"):
        path = Path(word[1:])
        if not path.is_file():
            refuse(f"no file {path}")
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    try:
        value = yaml.safe_load(word)
    except yaml.YAMLError:
        refuse(f"{word!r} is neither a value nor a file (`@path`)")
    if isinstance(value, str) and "," in value:
        return [item.strip() for item in value.split(",") if item.strip()]
    return value


# -- reading -------------------------------------------------------------------------------


@policies_app.command("ls")
def policies_ls(iam_url: str = IamUrl, as_json: bool = typer.Option(False, "--json", help="As JSON.")) -> None:
    """Every layer you reach: yours, your organizations', your teams', with your roles."""
    layers = _layers(iam_url)
    rows = []
    for subject in _subjects(layers):
        try:
            layer = layers.read(subject)
            state = f"version {layer.version}, {len(layer.rules)} rule(s)" if layer.written else "none"
        except LayersUnavailable as unavailable:
            layer, state = Layer(subject), f"not readable ({unavailable.status or 'no answer'})"
        rows.append(
            {
                "scope": subject.scope,
                "name": subject.label,
                "uid": subject.uid,
                "roles": list(subject.roles),
                "writes": subject.writes,
                "policy": state,
                "rules": sorted(layer.rules),
            }
        )
    if as_json:
        typer.echo(json.dumps(rows, indent=2))
        return
    for row in rows:
        may = "write" if row["writes"] else "read"
        typer.echo(f"{row['scope']:<13} {row['name']:<28} {may:<6} {row['policy']:<24} {', '.join(row['roles'])}")


@policies_app.command("rules")
def policies_rules() -> None:
    """Every rule a layer may hold, and what it says."""
    for name in RULES:
        typer.echo(f"{name:<24} {RULE_SAYS[name]}")


@policies_app.command("show")
def policies_show(
    me: bool = Me,
    org: str = Org,
    team: str = Team,
    agent: str = Agent,
    iam_url: str = IamUrl,
    as_json: bool = typer.Option(False, "--json", help="As JSON."),
) -> None:
    """One layer's rules as they are kept, and each tool's word in it."""
    layers = _layers(iam_url)
    layer = _target_of(layers, me, org, team, agent)
    if as_json:
        typer.echo(
            json.dumps(
                {
                    "scope": layer.subject.scope,
                    "uid": layer.subject.uid,
                    "version": layer.version,
                    "rules": layer.rules,
                },
                indent=2,
            )
        )
        return
    say(
        f"{_whose(layer.subject)}: "
        + (f"version {layer.version}" if layer.written else "no policy, it narrows nothing")
    )
    if layer.rules:
        typer.echo(_yaml(layer.rules))
    for row in layer_tools(layer.rules):
        say(f"  {row['tool']}: {row['decision']}")


@policies_app.command("in-force")
def policies_in_force(
    agent: str = typer.Option("", "--agent", help="An agent, by uid: what applies to it, not to you."),
    iam_url: str = IamUrl,
) -> None:
    """What applies to you, or to one agent: Shield documents and permission layers, as JSON."""
    layers = _layers(iam_url)
    try:
        answer = layers.in_force_for_agent(agent) if agent else layers.in_force(_subjects(layers)[0].uid)
    except LayersUnavailable as unavailable:
        refuse(str(unavailable), 1)
    typer.echo(json.dumps(answer, indent=2))


# -- writing -------------------------------------------------------------------------------


@policies_app.command("assign")
def policies_assign(
    source: str = typer.Argument(
        ..., help="A policy example's name (`policies examples ls`), or a YAML or JSON file of rules."
    ),
    me: bool = Me,
    org: str = Org,
    team: str = Team,
    agent: str = Agent,
    merge: bool = typer.Option(
        False, "--merge", help="Keep the layer's other rules: only the document's rules change."
    ),
    yes: bool = Yes,
    dry_run: bool = DryRun,
    iam_url: str = IamUrl,
) -> None:
    """Assign a policy to you, a team, an organization or an agent: it becomes its layer."""
    if source in EXAMPLES:
        rules, scope = example(source).rules, example(source).scope
    else:
        path = Path(source)
        if not path.is_file():
            refuse(f"{source!r} is neither a policy example nor a file: `policies examples ls`")
        rules, scope = yaml.safe_load(path.read_text(encoding="utf-8")) or {}, ""
        if not isinstance(rules, dict):
            refuse(f"{path} is not a mapping of rules")
    layers = _layers(iam_url)
    layer = _target_of(layers, me, org, team, agent)
    if scope and scope != layer.subject.scope:
        refuse(f"{source} is a policy for a {scope}, and this is {_whose(layer.subject)}")
    _keep(layers, layer, {**layer.rules, **rules} if merge else rules, yes=yes, dry_run=dry_run)


@policies_app.command("tool")
def policies_tool(
    tool: str = typer.Argument(..., help="The tool's name."),
    decision: str = typer.Argument(
        ..., help="allow, ask (a person approves each call), deny, or inherit (say nothing here)."
    ),
    me: bool = Me,
    org: str = Org,
    team: str = Team,
    agent: str = Agent,
    yes: bool = Yes,
    dry_run: bool = DryRun,
    iam_url: str = IamUrl,
) -> None:
    """One tool's word in one layer, and nothing else changed."""
    layers = _layers(iam_url)
    layer = _target_of(layers, me, org, team, agent)
    try:
        rules = edited_rules(layer.rules, tool, decision)
    except ValueError as refused:
        refuse(str(refused))
    _keep(layers, layer, rules, yes=yes, dry_run=dry_run)


@policies_app.command("set")
def policies_set(
    rule: str = typer.Argument(..., help="The rule's name (`policies rules`)."),
    value: str = typer.Argument(
        ..., help="Its value: a number, true or false, names separated by commas, YAML, or @file."
    ),
    me: bool = Me,
    org: str = Org,
    team: str = Team,
    agent: str = Agent,
    yes: bool = Yes,
    dry_run: bool = DryRun,
    iam_url: str = IamUrl,
) -> None:
    """One rule of one layer: a cap, a list, or a document (`set shield @shield.yaml`)."""
    if rule not in RULES:
        refuse(f"{rule!r} is not a rule of a layer: `policies rules` lists them")
    layers = _layers(iam_url)
    layer = _target_of(layers, me, org, team, agent)
    _keep(layers, layer, {**layer.rules, rule: _value(value)}, yes=yes, dry_run=dry_run)


@policies_app.command("unset")
def policies_unset(
    rule: str = typer.Argument(..., help="The rule's name (`policies rules`)."),
    me: bool = Me,
    org: str = Org,
    team: str = Team,
    agent: str = Agent,
    yes: bool = Yes,
    dry_run: bool = DryRun,
    iam_url: str = IamUrl,
) -> None:
    """Take one rule out of one layer: it then says nothing about it."""
    layers = _layers(iam_url)
    layer = _target_of(layers, me, org, team, agent)
    if rule not in layer.rules:
        refuse(f"{_whose(layer.subject)} has no {rule}", 1)
    _keep(layers, layer, {key: kept for key, kept in layer.rules.items() if key != rule}, yes=yes, dry_run=dry_run)


@policies_app.command("purchasing")
def policies_purchasing(
    org: str = typer.Option(..., "--org", help="The organization, by handle or uid: the purchasing rule is its own."),
    amount: str = typer.Option("", "--amount", help="The budget, in the currency's units: 300, or 12.50."),
    currency: str = typer.Option("EUR", "--currency", help="Three letters."),
    period: str = typer.Option("month", "--period", help="day, week or month."),
    counted: str = typer.Option(
        "person", "--counted", help="person (each their own budget) or organization (one for all)."
    ),
    suppliers: str = typer.Option("any", "--suppliers", help="any, or the suppliers' domains separated by commas."),
    within_budget: str = typer.Option("ask", "--within-budget", help="ask (each purchase approved) or allow."),
    over_budget: str = typer.Option("refuse", "--over-budget", help="refuse, or ask_owner."),
    clear: bool = typer.Option(False, "--clear", help="Remove the rule: agents buy nothing."),
    yes: bool = Yes,
    dry_run: bool = DryRun,
    iam_url: str = IamUrl,
) -> None:
    """What the organization's agents may buy: how much, from whom, and who is asked."""
    layers = _layers(iam_url)
    layer = _read(layers, _named(_subjects(layers), ORGANIZATION, org))
    rules = {key: kept for key, kept in layer.rules.items() if key != "purchasing"}
    if not clear:
        if not amount:
            refuse("say the budget with --amount, or --clear to remove the rule")
        money = currency.strip().upper()
        minor = parse_amount(amount, money)
        if minor is None:
            digits = minor_digits(money)
            places = f"at most {digits} decimals" if digits else "no decimals"
            refuse(f"--amount {amount!r} is not an amount in {money}: a positive number with {places}")
        domains = [] if suppliers == "any" else [item.strip() for item in suppliers.split(",") if item.strip()]
        rules["purchasing"] = {
            "budget": {
                "amount": minor,
                "currency": money,
                "period": period,
                "counted": counted,
            },
            "suppliers": {"allowed": "listed", "domains": domains} if domains else {"allowed": "any"},
            "within_budget": within_budget,
            "over_budget": over_budget,
        }
    _keep(layers, layer, rules, yes=yes, dry_run=dry_run)


@policies_app.command("company")
def policies_company(
    company: str = typer.Argument(
        "", help="The Odoo company, by name or by its id (digits): the one company sessions under this layer work in."
    ),
    org: str = Org,
    team: str = Team,
    agent: str = Agent,
    clear: bool = typer.Option(False, "--clear", help="Remove the pin: the layer names no company."),
    yes: bool = Yes,
    dry_run: bool = DryRun,
    iam_url: str = IamUrl,
) -> None:
    """Pin the one Odoo company an organization, a team or an agent works in."""
    if bool(company.strip()) == clear:
        refuse("say the company, by name or id, or --clear to remove the pin")
    layers = _layers(iam_url)
    layer = _target_of(layers, False, org, team, agent)
    rules = {key: kept for key, kept in layer.rules.items() if key != "connectionSettings"}
    if not clear:
        word = company.strip()
        rules["connectionSettings"] = {"odoo": {"company": int(word) if is_setting_id(word) else word}}
    _keep(layers, layer, rules, yes=yes, dry_run=dry_run)


@policies_app.command("rm")
def policies_rm(
    me: bool = Me, org: str = Org, team: str = Team, agent: str = Agent, yes: bool = Yes, iam_url: str = IamUrl
) -> None:
    """Remove a whole layer: it then narrows nothing."""
    layers = _layers(iam_url)
    layer = _target_of(layers, me, org, team, agent)
    if not layer.written:
        refuse(f"{_whose(layer.subject)} has no policy", 1)
    _keep(layers, layer, {}, yes=yes, dry_run=False)


# -- examples ------------------------------------------------------------------------------


@examples_app.command("ls")
def examples_ls() -> None:
    """Every policy example: its name, whose layer it is, what it does."""
    for item in EXAMPLES.values():
        typer.echo(f"{item.name:<36} {item.scope:<13} {item.says}")


@examples_app.command("show")
def examples_show(name: str = typer.Argument(..., help="The example's name.")) -> None:
    """One example, as the file `create` writes."""
    try:
        typer.echo(example(name).document(), nl=False)
    except KeyError as missing:
        refuse(str(missing.args[0]))


@examples_app.command("create")
def examples_create(
    names: list[str] | None = typer.Argument(None, help="The examples to create. Default: all of them."),
    out: Path = typer.Option(Path("policies"), "--out", "-o", help="The folder the files are written in."),
    force: bool = typer.Option(False, "--force", help="Replace a file that is there."),
) -> None:
    """Write policy examples as files to edit, then assign them with `policies assign`."""
    try:
        chosen = [example(name) for name in names] if names else list(EXAMPLES.values())
    except KeyError as missing:
        refuse(str(missing.args[0]))
    out.mkdir(parents=True, exist_ok=True)
    for item in chosen:
        path = out / f"{item.name}.yaml"
        if path.exists() and not force:
            say(f"kept as it is: {path} (--force replaces it)")
            continue
        path.write_text(item.document(), encoding="utf-8")
        typer.echo(str(path))


__all__ = ["examples_app", "policies_app"]
