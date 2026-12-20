# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""Generated Dogwood policy sets and traces, for comparing the Shield's evaluator with Dogwood's.

:func:`case` gives the same set and the same trace for the same seed. The
conditions are typed, closed and range-restricted, so that nearly all of them
are sets Dogwood accepts; they nest the operators, share variables between
predicates and put events on the edges of the windows. The traces hold two
principals, the three event kinds, sets written in another order and decimals
written with another number of digits.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

SCHEMA = """\
namespace Ns {
  entity User;
  entity Res;
  type In = { who: String, n: Long, ok: Bool, rate: decimal, tags: Set<String> };
  type Out = { who: String, n: Long };
  action "read", "write", "pay" appliesTo {
    principal: [User],
    resource: [Res],
    context: { input: In, output?: Out }
  };
}
"""

#: The default event schema of Dogwood without its pin: a predicate sees every principal's events.
UNPINNED = """\
decision event <A>::request {
    ...inputs(A),
    callerPrincipal: principalType(A),
    callerResource: resourceType(A),
    requestId: String,
}

event <A>::response {
    ...inputs(A),
    ...outputs(A),
    callerPrincipal: principalType(A),
    callerResource: resourceType(A),
    requestId: String,
}

event <A>::error {
    ...inputs(A),
    callerPrincipal: principalType(A),
    callerResource: resourceType(A),
    requestId: String,
}
"""

ACTIONS = ("read", "write", "pay")
KINDS = ("request", "request", "response", "error")
#: A condition's windows; the steps between two events add up to them often.
WINDOWS = ("2s", "5s", "10s", "1m")
STEPS = (1, 1, 2, 3, 5, 10, 55, 60)
VALUES = {
    "String": ('"ann"', '"bob"', '"c\\"d"'),
    "Long": ("0", "1", "2", "3", "-1"),
    "Bool": ("true", "false"),
    "decimal": ('decimal("1.5")', 'decimal("1.50")', 'decimal("0.25")'),
    "Set<String>": ('["x"]', '["x", "y"]', '["y", "x"]', '["x", "x"]'),
}
IN = {"who": "String", "n": "Long", "ok": "Bool", "rate": "decimal", "tags": "Set<String>"}
OUT = {"who": "String", "n": "Long"}


@dataclass(frozen=True)
class Generated:
    """A policy set and a trace, and whether each request sees its own principal's events alone."""

    seed: int
    policies: str
    trace: str
    pinned: bool

    @property
    def event_schema(self) -> str | None:
        return None if self.pinned else UNPINNED


class _Maker:
    def __init__(self, seed: int) -> None:
        self.random = random.Random(seed)  # noqa: S311 - the cases are the same for a seed, nothing is secret
        self.names = 0

    def fresh(self) -> str:
        self.names += 1
        return f"v{self.names}"

    def pick(self, items):
        return self.random.choice(items)

    def chance(self, share: float) -> bool:
        return self.random.random() < share

    # -- conditions ----------------------------------------------------------------------------

    def term(self, kind: str, bound: dict[str, str]) -> str:
        """A term of a type: a literal, the request's own field, a bound variable or a wildcard."""
        ways = [self.pick(("*", "_"))]
        if not kind.startswith("Set"):  # Dogwood takes no array written in a predicate
            ways.append(self.pick(VALUES[kind]))
        ways += [f"context.input.{name}" for name, its in IN.items() if its == kind]
        ways += [name for name, its in bound.items() if its == kind] * 2
        return self.pick(ways)

    def predicate(self, bound: dict[str, str], bind: dict[str, str] | None = None) -> str:
        """A predicate; it binds each variable of ``bind`` to a field of its type."""
        kind = self.pick(KINDS)
        fields = {f"input.{name}": its for name, its in IN.items()}
        if kind == "response":
            fields.update({f"output.{name}": its for name, its in OUT.items()})
        said: dict[str, str] = {}
        for name, its in (bind or {}).items():
            free = [path for path, kind_of in fields.items() if kind_of == its and path not in said]
            said[self.pick(free)] = name
        for path in self.random.sample(sorted(fields), self.pick((0, 0, 1, 1, 2))):
            said.setdefault(path, self.term(fields[path], bound))
        if self.chance(0.2):
            said["callerPrincipal"] = self.pick(("principal", "*", 'Ns::User::"ann"'))
        if self.chance(0.2):
            said["callerResource"] = self.pick(("resource", 'Ns::Res::"r1"'))
        body = ", ".join(f"{path}: {term}" for path, term in said.items())
        return f'Ns::Action::"{self.pick(ACTIONS)}"::{kind}' + (f"{{ {body} }}" if body else "{}")

    def atom(self, depth: int, bound: dict[str, str]) -> str:
        """A condition that stands alone under ``!``, an operator or beside ``since``."""
        if depth <= 0 or self.chance(0.5):
            return self.predicate(bound)
        return f"({self.condition(depth - 1, bound)})"

    def window(self) -> str:
        return f"within {self.pick(WINDOWS)}"

    def condition(self, depth: int, bound: dict[str, str]) -> str:
        """A condition closed over ``bound``."""
        if depth <= 0:
            return self.predicate(bound)
        way = self.pick(
            (
                "formerly",
                "formerly",
                "previous",
                "since",
                "since",
                "not",
                "and",
                "and",
                "exists",
                "count",
                "sum",
                "compare",
            )
        )
        if way in ("formerly", "previous"):
            return f"{way} {self.window()} {self.atom(depth - 1, bound)}"
        if way == "since":
            left = self.pick(("", "!")) + self.atom(depth - 1, bound)
            return f"{left} since {self.window()} {self.atom(depth - 1, bound)}"
        if way == "not":
            return f"!{self.atom(depth - 1, bound)}"
        if way == "and":
            return f"{self.atom(depth - 1, bound)} && {self.unfenced(depth - 1, bound)}"
        if way == "exists":
            return self.exists(depth, bound)
        if way in ("count", "sum"):
            return self.aggregate(way, bound)
        kind = self.pick(tuple(IN))
        own = f"context.input.{kind}"
        op = self.pick(("==", "!=", "<", "<=", ">", ">=") if IN[kind] == "Long" else ("==", "!="))
        return f"{self.predicate(bound)} && {own} {op} {self.pick(VALUES[IN[kind]])}"

    def unfenced(self, depth: int, bound: dict[str, str]) -> str:
        """The right of a ``&&``: whatever it holds may run to the end of the chain."""
        return self.condition(depth, bound) if self.chance(0.5) else self.atom(depth, bound)

    def exists(self, depth: int, bound: dict[str, str]) -> str:
        name, kind = self.fresh(), self.pick(tuple(VALUES))
        inner = {**bound, name: kind}
        found = f"formerly {self.window()} {self.predicate(bound, {name: kind})}"
        if self.chance(0.3):
            found = f"{self.atom(0, bound)} since {self.window()} {self.predicate(bound, {name: kind})}"
        ways = [self.condition(depth - 1, inner), f"!{self.atom(depth - 1, inner)}"]
        if kind == "Long":
            ways += [f"{name} {self.pick(('<', '<=', '>', '>=', '!='))} {self.pick(VALUES[kind])}"] * 2
        elif kind != "decimal":
            ways.append(f"{name} {self.pick(('==', '!='))} {self.pick(VALUES[kind])}")
        return f"exists ({name}: {kind}). ({found} && {self.pick(ways)})"

    def aggregate(self, way: str, bound: dict[str, str]) -> str:
        at, value = self.fresh(), self.fresh()
        kind = "Long" if way == "sum" else self.pick(("String", "Long", "decimal", "Set<String>"))
        timed = self.chance(0.6)
        valued = way == "sum" or not timed or self.chance(0.4)
        domain = ([f"({value}: {kind})"] if valued else []) + ([f"({at}: Timepoint)"] if timed else [])
        body = self.predicate(bound, {value: kind} if valued else None)
        if timed:
            body = f"({body} && tp({at}))"
        head = f"sum {value}" if way == "sum" else "count"
        said = f"({head} for {', '.join(domain)}. where (formerly {self.window()} {body}))"
        op, bar = self.pick((">", ">=", "<", "<=", "==", "!=")), self.pick(("0", "1", "2", "3"))
        if self.chance(0.5):
            return f"{said} {op} {bar}"
        total = self.fresh()
        return f"exists ({total}: Long). ({said} == {total} && {total} {op} {bar})"

    # -- a set and a trace -----------------------------------------------------------------------

    def policy(self, index: int) -> str:
        scope = self.pick(("action", f'action == Ns::Action::"{self.pick(ACTIONS)}"'))
        effect = "permit" if index == 0 else self.pick(("permit", "forbid"))
        said = f"{effect} (principal, {scope}, resource)"
        for _ in range(self.pick((1, 1, 1, 2))):
            keyword, body = self.pick(("when", "when", "unless")), self.condition(self.pick((1, 2, 3)), {})
            if self.chance(0.2):
                plain = self.pick(("context.input.n > 0", 'context.input.who == "ann"', "context.input.ok"))
                said += f"\n{keyword} {{ {plain} {self.pick(('&&', '||'))} temporal {{ {body} }} }}"
            else:
                said += f"\n{keyword} temporal {{ {body} }}"
        return said + ";"

    def record(self, shape: dict[str, str]) -> str:
        def written(kind: str) -> str:
            # A trace writes a decimal bare, as Dogwood's own do, or with its constructor.
            said = self.pick(VALUES[kind])
            return said[9:-2] if kind == "decimal" and self.chance(0.5) else said

        return "{ " + ", ".join(f"{name}: {written(kind)}" for name, kind in shape.items()) + " }"

    def trace(self) -> str:
        at, lines = 0, []
        for n in range(self.random.randint(4, 24)):
            at += self.pick(STEPS)
            kind, action = self.pick(("request", "request", "request", "response", "error")), self.pick(ACTIONS)
            who, what = f'Ns::User::"{self.pick(("ann", "ann", "bob"))}"', f'Ns::Res::"{self.pick(("r1", "r2"))}"'
            given = self.record(IN)
            context = f" request_context(input: {given})" if kind == "request" else ""
            output = f", output: {self.record(OUT)}" if kind == "response" else ""
            lines.append(
                f"@{at} scope(principal: {who}, resource: {what}){context} "
                f'Ns::Action::"{action}"::{kind}(input: {given}{output}, callerPrincipal: {who}, '
                f'callerResource: {what}, requestId: "q{n}")'
            )
        return "\n".join(lines) + "\n"


def case(seed: int) -> Generated:
    """The policy set and the trace of a seed."""
    maker = _Maker(seed)
    policies = "\n\n".join(maker.policy(n) for n in range(maker.pick((1, 2, 2, 3))))
    return Generated(seed, policies, maker.trace(), maker.chance(0.6))
