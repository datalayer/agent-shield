# datalayer-agent-shield-dogwood

[Dogwood](https://github.com/dogwood-policy/dogwood)'s reference interpreter, from Python.

Dogwood is Cedar plus temporal conditions: what may happen given what already happened. Its reference interpreter and its CLI are written in Rust. This package compiles one release of it (v1.2.1, commit `eea59a0`) into a Python module with typed functions.

```python
import agent_shield_dogwood as dogwood

found = dogwood.check(policies, policy_schema=schema)
for one in found.diagnostics:
    print(one)  # policies line 3, column 17: …

done = dogwood.replay(policies, trace, schema)
for verdict in done.verdicts:
    print(verdict.timestamp, verdict.allowed, verdict.rules, verdict.errors)
```

| Function | What it gives |
|---|---|
| `check(policies, *, policy_schema, event_schema, macros)` | `Check`: whether the set holds, its counts, and each `Diagnostic` with its line and column. Without `policy_schema`, the syntax and the macros alone |
| `format(policies)` | the set laid out as `dogwood format` does |
| `lower(policies, policy_schema, *, event_schema, macros)` | `Lowered`: the Cedar policies and the schema with the temporal fields |
| `replay(policies, trace, policy_schema, *, event_schema, macros)` | `Replay`: a `Verdict` per decision (the rules that decided, the errors), and the history events the event schema left out |

Every argument is a text, not a path.

## For checking, not for enforcing

Dogwood's README says its interpreter is **not** intended for production use. This package serves to check a policy set, to replay a trace and to compare another evaluator with the reference. [Agent Shield](https://github.com/datalayer/agent-shield) uses it for that, and decides a running session with its own evaluator.

## Limits

- A set or a schema is at most 1 MiB, a trace at most 16 MiB and 20,000 events; a larger one is refused with `InputTooLarge` before Dogwood runs.
- A panic in the interpreter is an `EnginePanic`, never an answer.
- A decision with an evaluation error is a deny, the rule Dogwood gives its own bindings. `dogwood replay` prints Cedar's decision with the error beside it.
- The GIL is released while Dogwood runs. A call cannot be interrupted.
- Information providers (scripts) are not offered.

## Build

Rust 1.95 or later:

```bash
pip install maturin
maturin build --release --locked --out dist
```

## License

The binding is under the BSD 3-Clause License. The compiled module contains Dogwood and Cedar, under the Apache License 2.0: see `NOTICE` and `LICENSE-APACHE`.
