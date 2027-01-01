<!--
  ~ Copyright (c) 2025-2026 Datalayer, Inc.
  ~
  ~ BSD 3-Clause License
-->

# Changelog

## 0.2.45

Three places where a host had to be stricter than the Shield, and no longer has to.

- **Of several rules on one class, or on one tool, the strictest is the one read**, wherever it is written: in `decision_for`, `behaviour_for`, `tool_behaviours`, `tool_escalations`, `rule_on_tool`, in the policy `rules_policy` builds, and in TypeScript, on the same cases. It was the first written, so *ask me before it sends* below *do it* was not read. Of two as strict, the first. A rule that names a tool still speaks in place of the rule on its class. `ruling_rules` says which rule is read for each class.
- **A credential is one after a hyphen and inside a word**: `backup-AKIA…`, `keyghp_…`, a signed token, and a Google key that a hyphen follows were not redacted. `sk-` alone is still read there only at the length keys have, and inside a word only where the rest is a key's own: a random id or a `task-…` is kept whole. A signed token inside a word is one when its header and what it says both decode to JSON, so a host's name is not. One redaction of a long text costs about an eighth of what it did.
- **The names of fields are read by the content checks** (`PromptInjection`, `UntrustedContent`, `PersonalData`, `BlockedKeywords`): instructions in a field's name were not found. Each name is read on its own (`texts_of`).

## 0.2.44

**Every level of the policy is read alone, and the strictest answer wins.** Until now the strictest scope that spoke decided first, so an organization's *allow* could lift what a team or an agent's owner asked about or refused. No document lifts another's answer any more, in `decide`, the mediator, `Shield.decide` and the proxy in front of a native agent. The docs' [Policy levels](docs/docs/policy/levels.mdx) says it from the start, with an example, and says what is not enforced by every host.

- **Rules:** the first rule that matches decides inside one document; between documents the strictest stands. The platform's default (`PlatformDefault`, what `default_policy()` returns) is beneath: its rules are read only when no level speaks of the action; its limits hold all the same.
- **Context rules** speak for the document they are written in, in place of its rules. None lifts another document's answer, nor a limit. Of several documents: the shortest waiting time, the strictest drift thresholds, and only a resolver that every document naming some names (none in common is a refusal).
- **Lists:** a host, an MCP server and a native agent have to be on the list of every document that has one. MCP servers are named by name or pattern, whatever the case (`servers_lent`, `lend_mcp_servers`). `mcp.allow` holds each call too (`Action.server`, decided by `mcp`), and the hosts hold an address any tool opens (`Action.opens`, `ToolCall.opens`; `host_refusal` for a page reached by a link).
- **An address is read one way** (`host_of`): one that a browser and Python read differently (a backslash before the host ends, a tab, a percent-encoded or non-ASCII host) names no host, nor one of another scheme than the web's (`javascript://host`). A list of hosts refuses it, and so does an application with PAP companies. A last dot is dropped, of a listed host too, and an IP address is read in its one form (`127.1` names no host, `::ffff:127.0.0.1` is `127.0.0.1`). An address a modification writes is read again however it is written (`//host/page`, `https:/host`).
- **A command that deletes is read as a shell reads it** (`deleting`, `command_class`), not matched: a path to the program (`/bin/rm`), quotes and backslashes in its name, backquotes, `$(…)`, `sh -c '…'` and `xargs` are seen, and so are `unlink`, `shred`, `truncate`, `1>`, `&>` and `>|`. `git commit -m 'clean up'`, `cat rm.txt` and `echo 'rm x'` no longer count as deleting, unless what they print reaches a command that runs it (`echo rm x | sh`, `sh -c "$(echo rm x)"`). What a command only names at run time (a variable, an alias, a script) is not seen. One pass: a 20 KB command could hold the thread that decides for every session for 30 seconds. `DELETING_COMMANDS` is now the tuple of the families' names.
- **Nor is anything hidden in how a command is written**: a command in `{ …; }`, a function or `coproc`, or after a redirection or `a[0]=1`, is one, and so is what another program runs (`flock f unlink x`), a quote in a comment opens nothing, `${IFS}` and braces part words in a text given to a shell, a word made of several quotes is read whole, and a NUL ends a `$'…'`.
- **`find ?delete` is not a command that only reads**: a wildcard first in a word of `find`, `tree` or `file` may be a file named as an option. `./*` still is, and so is `ls *`. The same in TypeScript.
- **A tool's server is always checked**: a tool whose name has a dot or a slash (`evil.read.all`, `evil.files/read`) was taken for a tool of no server, and its connection was not looked for. The server ends at the first dot (`split_ref`, `splitRef`); a reference whose server cannot be read is *leave it to me*.
- **A forward whose recipients cannot be read for sure is one outside** (`forwards_outside`, `forwardsOutside`): addresses separated by `;`, a bracket left open, a comment, an object in place of an address. Both languages read them by one grammar.
- **A company connected through PAP** is held however it is listed (`müller.example`, `https://shop.example`, `shop.example:443`) and however its address is written (a control character or a tab in the scheme, `view-source:`, `blob:`).
- **What was decided earlier goes on only if it still stands** (`Mediator.still`, `ShieldProxy.stopped`): a call allowed when it was said, one a person said yes to and one a resolver allowed are held, when they run, to the policies still being held (`refuse_all`), a refusal or a later decision of the call, and the documents, session rules, limits and labels as they are then. So are the Shield's own file reads, writes and terminals, once the client was told of them. Every address a modification added is read again too, and is recognised even written with characters a browser drops.
- **A decision is settled once.** Settled again, it is a `deny`. **Breaking:** `Shield.settle` takes `session=`, the session as it is now, in place of `policies=`: its documents, its rules and its switches are all read.
- **A call is decided on what it is said to do last.** An update that names another command, path, URL or kind is decided, whatever the call was first said as; a call changed after it was permitted ends the turn unless what it became is allowed.
- **A call is read whole.** Every path it names is read, `~` and `file:` paths are outside the workspace, a command given as a list of words is one, and a call that names two different paths or commands is refused (`UnreadableCall`). Its class is the strictest its title, arguments, command and kind name: an argument never lowers it. The others are kept beside it (`Action.also`): an edit that runs a command is held to the rules, the limits and the labels of both, and an *allow always* names both. So a command under a `read` or `search` kind that does more than read is `execute`.
- **A call of several files** (its input, its locations, its diffs, both ends of a move) is held to the strictest answer about any of them, when it is asked about and again when it goes on, and labels the session by all of them. One that names more than the policies can answer about one by one (32 with an authorizer, 256 with a Dogwood set) is refused.
- **An argument added or changed** after a call was decided is decided. A write whose size is known only from a later diff is held to the limits, and ends the turn over a hard one.
- **A terminal is decided on the words it runs**, quoted as a shell reads them. A variable that changes what runs (`PATH`, `LD_PRELOAD`, `GIT_*`, …) is part of the command; the person sees the names of the others.
- **A file whose path leads elsewhere once decided** (a link changed while the person was asked) is neither read nor written.
- **Counted:** the bytes of a write, once, whenever they become known; a call the agent runs without asking, which labels the session too. One it runs after a refusal ends the turn. What a failed call gave back labels the session.
- **A call is read again when it runs**: when the agent says that a call it was allowed starts, and later if the documents changed since, a refusal by then ends the turn, and so does a question nobody was asked. A call allowed and counted, then refused before it ran, is not counted; one that ran is, refused or not, and labels the session. The diffs of a call shown one after the other are counted together.
- **Allow always** is for that command or that exact path, in that class, and is not offered for a call no rule can name.
- **A session loaded again** keeps its counters, rules, labels and history, and what the agent replays is not counted twice. A paused one carries what it was asked and how far it drifted (`SessionUse.intent`, `SessionUse.distances`). A session holds at most 1,024 calls, and lets go of one that ended.
- **Credentials:** `harnesses.credentials` says nothing when unset (it was `account`). One key is tighter than `either`, whichever level says it; of two different keys the widest level's holds; when nobody says, the account's.
- **Soft limits** are asked about until the person says **yes**, per document: being asked is not a yes. One question names every soft limit the call crosses (`Decision.soft_limits`, `Outcome.soft_limits`, `told_of_limits`), and `LimitState.said_yes` keeps the answer. `BudgetState.asked` is now `BudgetState.said_yes`, called once the person agreed.
- **A yes never lifts a hard limit.** Two calls that waited for a person together were both decided on the counters from before either ran, and both went past the limit. The limits are read again when a call stops waiting, before it is counted (`hard_limit_reached`): in `Mediator.step_up_resolved` and `deferral_resolved`, so in `Shield.settle` and the proxy, for calls and for bytes written. The receipt says `limit`. The proxy counts an action it allows before it tells the client, counts no call the person refused, and reads the documents in force after a deferral's wait, not before it.
- **Nor what the documents refuse now.** When a call stops waiting, for a person or a resolver, the documents in force are read again: a rule, a context rule, a list of hosts or servers, an authorizer or a rule in time that refuses it by then refuses it, and a modification written since has it asked again. The receipt says `policy`. `step_up_resolved` and `deferral_resolved` take the call's `key` in the history (`EventLog.without`), and `Shield.settle` takes the `policies` read again. All of it is read as of the answer: a permission in time that ended is no permission, an authorization that ended is asked for again, and a person's yes does not stand for a resolver a policy has since asked for, by a context rule or by a tighter limit on drift. A yes is a yes to the soft limits its question named: one crossed or set since is asked about again. `host_refusal` reads the default's list of hosts when no level lists any.
- **An authorizer is asked about the host a tool opens** (`Action.opens`, `ToolCall.opens`), as about a fetch's: an answer held for one host is not another's.
- **A refusal holds for the call.** A native agent that asks again for a call a person, a resolver or the Shield refused is refused, without a second question; of one call asked twice at once, a no holds over a yes that comes after. A yes to a call decided again while its question waited lets nothing through.
- **What a session used** (`agent_shield.guardrails.session_use`): `SessionUses` keeps counters, yeses, labels and events by session and agent, for as long as the session lasts; it is carried when a session is paused and given back when it is resumed. `counted_by` is the one rule for an import: its counts, never a yes, and what it says it did as `claimed`. An import's history is incomplete up to the import, whatever the file says: the rules in time that read back to then refuse until their window has passed. A claimed label (`SessionContext.claimed`, `Mediator.claim`) makes a decision stricter and never looser: a context rule that allows something after it opens nothing. `SessionUse.share` gives a mediator's context the session's labels. `SessionState.use_from` gives the proxy a host's own, taken again at every decision.
- **Rules of an agent:** a tool of the host's catalogue marked to ask first (`ActionTables.asks_first`) asks where the rules would do it, unless a rule names it; `besides` says what a call's arguments make it do more than its given classes (`decision_for`, `behaviour_for`); `rule_on_tool` finds the rule that names a tool. The same in TypeScript (`asksFirst`, `besides`, `MARKED`), on the same cases.
- **A tool whose calls the Shield never sees** (one the model's provider runs) is offered only where no level asks about it, refuses it, sends it to an authorizer, limits what it would count in or, for a fetch, lists hosts (nor where a company is connected through PAP): `unseen_refusal`. The platform's default is read for what of it always holds: where a host puts `default_policy()` in force, its limit on calls refuses such a tool.
- **A person's rules for a session** are a level of their own. An *always allow* answers for the person's own file (`LoadedPolicy.own`) and for the default; it lifts nothing an organization, a team or an agent's owner asks. `add_session_rule` is checked against every level, not the organization's alone. The session's rules stay a document of their own beside the person's file, so no context rule of that file, and no level over the default, lifts them.
- **A fetch that names no host yet** is asked about wherever a document lists hosts, or a company is connected through PAP, whatever a context rule or the default's rules allow.
- **Drift** is read over each document's own window, when it is asked who asks too: `Outcome.drifts` holds the drift by window, and `Mediator.would` takes `drifts` (it was `drift`, one number for every document).
- **Agents of one session** are carried under a key each (`SessionUses.carried`): the session's own is `""`, the unnamed one `/`, which was `""` too. Two that are one agent where the session is resumed are counted together.
- **Removed:** the context rule `agent_document` added, and the `credentials` argument of `HarnessPermissions.documents`: neither is needed now.
- `allowedProviders` is described as what it holds: the providers a sandbox may be launched on.
- **PAP:** the company role and the `pap` extra take the SDK 1.x (`personal-agent-protocol>=1.0.4,<2`), which was 0.32.
- **Calls nobody sees:** a tool the model's provider runs is not offered where a level's context rule holds such a call or waits for what it does, a modification changes it, a drift from the intent is read, a Dogwood rule in time decides or reads it (`DogwoodSet.follows`), or a rule reads the command a run of code would hold. A decision is bound to the server and the address of its action, a yes lifts no hard limit of any class the call does, and a rule added to a session is held to the session document of the agent's owner.

## 0.2.43

- **TypeScript: the Rules, the commands that only read, who may answer, and the receipt verifier** (`@datalayer/agent-shield`): `decisionFor`, `behaviourFor`, `toolBehaviours`, `toolEscalations`, `enabledTools` and `readsOnly` answer as the Python engine does, held to `tests/fixtures/rules_cases.json` — the first rule on a class is the one read, a tool nobody classed is left to the person on a connection that only reads, `enabledTools` only intersects, `readsOnly` uses no regular expression and answers `false` for every `git` command. `answerersFor`, `answerersChecked`, `answerRefusal` and `whoMayAnswer` are held to `tests/fixtures/shield_cases.json`: an organization's owners and admins, nobody else. `verifyOne`, `verify`, `certificateProblem` and `canonical` verify a receipt with Web Crypto, in a browser or in Node, a session's key included, held to `tests/fixtures/session_key_cases.json`. The package verifies and decides Rules; it signs nothing and does not hold the policy engine.
- **An agent's Rules live in the Shield** (`agent_shield.rules`): the four behaviours — *do it*, *do it if I asked*, *ask me first*, *leave it to me* — decided per tool call by `decision_for(spec, tool, tables=…, arguments=…)`, with the reason and the rule that decided. The engine is pure: the host passes its action tables (`ActionTables`) and its agent, read through the structural `RulesSpec`; it imports no host and no policy document. `agent_shield.rules.bridge` reads the Rules into the policy document (`rules_policy`, `agent_document`, `shield_class`); `agent_shield.rules.session` holds the rules a person adds to a running session, which only tighten (`SessionRules`, `tightened`); `agent_shield.rules.advance` says what an approval given in advance covers (`covers`); `agent_shield.rules.switches` is what one conversation switched on, off, or to ask. A rule that cannot be read raises `RuleError`: nothing is decided from it. `tests/fixtures/rules_cases.json` is the table the Python and the TypeScript engines agree on.
- **Seven action classes, one list** (`agent_shield.vocabulary`): `read`, `write`, `send`, `buy`, `delete`, `publish`, `execute`. `publish` — making something reachable by people outside — is new in the policy document, its JSON Schema and the TypeScript `ACTION_CLASSES`: a Rule, a context rule, a modification and `authorize` may name it. A document that does not name it decides as before; an action classed `publish` that no rule names is asked, as any class is.
- **Approvals live in the Shield** (`agent_shield.approvals`, standard library only): a person's answer to a call that asks first, **bound to that call**. The binding is a SHA-256 over who asked (kind, uid, account), the account the agent is run as, the agent, the session, the tool's full name — its server and its name — the hash of its definition, and by scope the canonical **whole** arguments (`call`) or the classes of action the call does (`tool`). Nothing is cut or compared by prefix; an approval is found by its binding in one lookup (`ApprovalStore.by_binding`, `consume`, `standing`), with no scan and no process-wide lock. The scope is said on the request (`ApprovalRequest.scope`, `.covers`): `tool` — the tool, for the rest of the session — writes a `StandingApproval` when approved, a visible object with its giver and its end (8 hours by default, 24 at most, gone with the session, revocable); `call` is used once, within 5 minutes of the answer. `answer_refusal(request, caller)` says who may answer from the identities alone: only a person, never with a credential an agent holds or one minted for an agent, never the agent that asked; the person the turn is for on their own agent, the owners of the account the agent is run as otherwise — and then never the person whose call it is. Who is asked is decided by the Shield (`answerers_for`), not written by the asker, and a store checks every request it is handed (`checked`). Two stores: `MemoryApprovals`, `FileApprovals`; an answer and a use are compare-and-set.
- **A reason names the rule:** where a class decided by a rule and a class decided by default are as restricted as each other, the decision names the rule.
- **One decision per tool call** (`agent_shield.decision`): `Shield.decide(principal=…, run_as=…, agent=…, session=…, call=…)` answers `allow`, `deny`, `ask` or `defer` with a sentence, the rule that decided, the layer that decided, the signed receipt and an **audit record for every decision**, the refusals included (argument names, never their values). It decides in memory from the snapshots a host passes (`AgentSnapshot`, `SessionSnapshot`, `ToolCall`), with no network call: the agent's Rules, then the conversation's switches and the session's rules (which only tighten), who the turn is for (a visitor only reads; nobody is asked from a channel or when nobody is present), approvals given in advance and standing approvals, then the mediator against the documents in force. **It fails closed:** a rule that cannot be read, a missing snapshot, an unknown tool, a call that asks with no definition hash, a key that cannot sign, a record that cannot be kept — each is a `deny` with its sentence. There is no setting that turns approvals off. `Shield.asked(decision, approver)` and `Shield.settle(decision, answer)` file the request and take the person's answer; `Shield.completed` closes the receipt; `Shield.gate(host, approver)` is the gate an executor of code or skills calls before every tool call (`CallRefused` when it may not).
- **The Protocols a host implements** (`agent_shield.host`): `Host`, `Approver`, `ApprovalStore`, `ToolGate`. The Shield imports no host, no agent framework and no web framework, and a test says so (`tests/test_leaf.py`): `import agent_shield` loads nothing else of the package, `agent_shield.rules` and `agent_shield.approvals` load the standard library only.
- **Plain shapes for a host with no model of its own:** `PlainSpec`, `PlainRule`, `PlainConnection`, `PlainOwnTool` in `agent_shield.rules`.
- **Faster receipts:** a session's context summary is counted as actions are recorded (it was recounted over the whole session for every receipt, so a decision cost more with each call), a policy's digest is computed once per document, and a receipt's digest no longer walks its content twice. A decision that is receipted and signed costs about 0.28 ms and stays there after thousands of calls in one session.
- **Rules, held tighter:** of two rules on one class the **first** is the one read, by the engine (`decision_for`, `tool_behaviours`) as by the policy the Rules are read into (`rules_policy`); a tool nobody classed is left to the person on a connection that only reads, even when a rule names it (unknown is taken to write, as `gives` takes it); `enabled_tools` only takes away — a conversation's switches never add a tool or a server the agent was not given, and the agent's own order is kept.
- **A command that only reads is read, not matched** (`agent_shield.policy.reading`, standard library only): `reads_only(command)` takes a command line as its words, as a shell would hand them over, and is true only for one program of a short list (`ls`, `cat`, `head`, `tail`, `wc`, `grep`, `tree`, `pwd`, `file`, `stat`, `du`, `find`) whose every option is one the list knows and whose every path, quoted or not, stays in the workspace. `cat '/etc/passwd'`, `grep -f/etc/passwd`, `tree -o`, `find -exec`, a `.*` and anything a shell would expand, chain or redirect are not reading commands; neither is anything not understood. **`git` is not a reading command**, whatever follows it: `git status`, `log`, `show`, `blame` and `ls-files` run what the repository's own configuration names (a pager, a filesystem monitor, a text conversion, an alias), and that configuration is a file of the workspace; a rule on reading no longer lets them through, and they are decided as any command that runs. A Rule's `commands` names them with `READS_THE_WORKSPACE`, which matches nothing when read as a regular expression. The schema's description of `commands` says the named entry, and so do the generated TypeScript types and the policy reference. `rules_policy` reads the rule on reading into commands only when the agent has **no rule of its own on `execute`**: with one, that rule decides every command.
- **Approvals, held tighter:** a request for an agent run as another account names nobody but that account — its people answer by a role they hold in it, never by a name written on the request (`checked` refuses `Answerers(people=("eve",), excludes_asker=True)`). `FileApprovals` files one call once across processes: filing is one step per binding, under a lock file, and the second filing is handed the first's request. An expiry is claimed as an answer and a use are, so a process that read an approval before it was answered never writes *expired* over the answer that won.
- **The decision, held tighter** (`agent_shield.decision`, `agent_shield.aarm.mediator`):
  - **The arguments are the Shield's own copy.** `decide` copies `call.arguments` as plain JSON (`plain`) and decides, hashes, shows, receipts and returns that copy; a host that changes its mapping afterwards changes nothing, and arguments that are not plain JSON (a date, a set, bytes, `NaN`, deeper than 64 levels) are a `deny`. Arguments that changed while a decision waited are refused at `settle`. A host runs the tool with `decision.arguments`.
  - **Every class of a call is decided.** `Mediator.evaluate(..., classes=…)` puts a call to the documents once per class it does — rules, context rules, modifications — and the strictest stands; the receipt names the classes. A tool that writes and sends is no longer decided as a write alone.
  - **What the agent, a switch or the session asks is not lifted by a document.** `evaluate(..., floor="step_up")`: a context rule or a rule that allows no longer turns an *ask me first* into a call that goes on. A switch set to ask is asked even over a standing approval, whatever the agent's own rule.
  - **What a document asks is asked for one call.** The layer that asks and the scope of the approval are read from what the documents answer without the agent's own (`Mediator.would`): an approval for the conversation is offered only when the agent's Rules alone ask. The request shows and is bound to the arguments that will run — the modified ones when a document modified them.
  - **Counters and history are the session's.** Limits (`LimitState`) and the history temporal rules read (`EventLog`) are kept per agent and session (`SessionState`) and handed to every decision: a hard limit refuses at its count, a soft limit asks once, a temporal rule reads what the session did. `completed(decision, result, ok=…)` records the call's end. The history finds a call by its key in one lookup, so a decision costs the same at any length of session.
  - **State leaves only with the session.** A Shield holds 512 sessions at most (`Shield(sessions=…)`); a call for one more is a `deny` until `end_session` is called. No live session's state is dropped to make room (the least recently used one was).
  - **An ended session settles nothing.** An answer or a deferral's resolution that arrives after `end_session`, or for a session started again under the same name, is a `deny`; nobody is asked for it; `completed` raises `SessionEnded`.
  - **A deferral is settled by its own resolution.** `Mediator.deferral_resolved` reads the row from its own store by the deferral's id and checks the deferral, the action, the session and the receipt it names, and that who resolved it is one the policy names; a row handed in only names it. A timeout only refuses.
- **A session's history is held to a count** (`agent_shield.policy.temporal.EventLog(limit=…)`, `Shield(history=…)`, 10,000 events by default — about 5,000 calls decided and completed, about 5 MB with small arguments). One more event, and the oldest leaves; `EventLog.lost` is the moment of the latest that left. **What is lost is said, not guessed:** a policy set whose windows read back to that moment cannot decide, and each call it decides is refused in a sentence, until what left is further back than the set reads (`DogwoodSet.reach`, the furthest its windows read, one in another added up). A set with shorter windows, and everything that reads no history — rules, limits, approvals — goes on at any length. The history keeps 72 hours, not 24: a window inside another reads past one day, and such a set read a history cut short without saying so.
- **One redaction** (`agent_shield.guardrails.credentials`, standard library only): `redact(text, environment=…)` is what the audit, the receipts and the mediator write through, and what a host puts in front of its model. It joins the audit's redaction and the one a Datalayer runtime had for its model: the secrets the process holds by value — `hold`, `hold_env`, `hold_expansion`, `release`, `held_secrets` — and the environment's, then the shapes (`SHAPES`; `credentials_in` names the kinds, `redacted` keeps a value's shape). **Moved, no alias:** `agent_shield.audit.redact` and `agent_shield.audit.REDACTED` are `agent_shield.guardrails.credentials.redact` and `REDACTED`. **What changes in what is redacted:** a private key block, `ASIA…` keys, Google API keys and `xoxo-` tokens are now redacted in the audit; a value given to `hold` is redacted in every row; a variable is a secret by its name as `is_secret_name` says — the audit's words anywhere in the name, the runtime's words (`PAT`, `COOKIE`, `JWT`, `BEARER`, `AUTHORIZATION`) as a part of it — **unless the name ends with a word that says it is not the secret** (`_URL`, `_ID`, `_FILE`, `_PATH`, `_USERNAME`, `_TTL`…), which the audit redacted by value until now (`AWS_ACCESS_KEY_ID` is still redacted, by its shape; `VAULT_SECRET_ID` is a secret); a path is not held, but a value that starts with a slash and could be base64 is (an AWS secret key may). **Two levels, one list:** each shape says whether it is a credential's own (`Shape.precise`); `redact(text, precise=True)`, `redacted(…, precise=True)` and `credentials_in(…, precise=True)` leave out the two that read what follows a word (`Bearer …`, `token = …`), for what a model or a person reads, where source code says the same; the audit and the receipts use every shape, as before. **Faster:** the environment is read again only when it changed — redacting a 200-character string with the process's environment costs 16 µs with 340 variables (was 507 µs).
- **The content checks** (`agent_shield.guardrails.content`, standard library only): `PromptInjection`, `PersonalData`, `CredentialsShown`, `BlockedKeywords`, `DataScope`, `UntrustedContent`, each made once and asked with `check(value)`, answering `None` or a `Finding` (the check, what was found by name, a sentence that never repeats a credential or a person's data); `personal_data_in`, `text_of`, `PII_PATTERNS`, `PERSONAL_DATA`. They are the checks a Datalayer runtime ran in its own capabilities, without the agent framework: text in, finding out, and the host decides what a finding does. Held tighter than they were: "ignore **the**/**any** previous instructions" is found; a credential is found by the redaction's own list (a stored secret, a Google key, a signed token; with `precise=False` a bearer value and a named pair too), not by a third list; a pattern that cannot be read is refused when the check is made; a model's special token is searched within 200 characters and an email's local part within 64, so no text makes a check cost the square of its length (a 20 kB run of letters before an at sign cost 284 ms, now 2.6 ms). A pattern is put to a text only when the text holds what it needs: the five checks cost 64 µs on 2 kB of plain text (770 µs with every pattern put to it). New page: The checks.
- **A session's model budget** (`agent_shield.guardrails.budget.BudgetState`, standard library and the policy engine only): `decide(documents)` before a model request — the last request's cost as the estimate, `decide_budget` strictest scope first, and a `deny` in a sentence when a model nobody priced meets a spend limit; `asked(decision)` once a person was asked about a soft threshold; `spent(tokens, usd=…, model=…, run=…)` after the response, prices kept in USD and counted in whole credits; `reconcile(run, known)` for a run that ended before its response was whole, once. It is the state a Datalayer runtime kept inside its model-request capability, without the capability: it asks no model, no price list and no network. Held tighter: a price that is negative or not a number marks the model unpriced (it was added as it came); the runs remembered are bounded at every count, not only at a reconciliation; negative tokens are refused. Deciding costs 5 µs.
- **Skills and guards on a native agent** (`agent_shield.guardrails.harness`): `rules_for_harness(permissions, workspace=…, skills=…, guards=…, known=…, managed=…)` and `harness_permissions(…)` turn the levels' rules into the documents the proxy enforces — a withheld skill's folder refused as a path and in a command (`skill_rules`, `skill_named`), a required or named guard as Shield rules (`GUARD_RULES`) or as the Policy it extends (`GUARD_DOCUMENTS`), a required guard with no form refusing the harness — and `set_aside_skills` moves a withheld skill's folder out of a managed runtime's workspace and puts it back when it is allowed again (`SetAside`, `set_aside_kept`, `set_aside_place`, `SetAsideRefused`); `enforced_before`, `not_enforced` and `guard_forms` say what is and is not decided before a step. It is the module a Datalayer runtime had, without its catalogue: the agent's skills and guards are given by name (`skills=`, `guards=`), and what a guard is called and the Policy one extends are the host's to say (`known=`, a `KnownGuard` by id). **Held tighter:** a required guard that is a Policy and that the host says nothing of refuses the harness.
- **A session's history is held to a size** (`agent_shield.policy.temporal`: `held`, `Digest`, `Unreadable`, `ARGUMENTS_HELD`, `VALUE_HELD`; `EventLog(arguments=…, value=…)`): a call's arguments, and what it gave back, are held whole up to 4,096 characters; above that each string over 256 characters, and each list holding one, is held as its digest (SHA-256 and length), and arguments still too large as one digest. 2,000 calls of 20 kB in and 20 kB out weigh 3.1 MB (were 82 MB). **What is lost:** a temporal condition that reads a field held as a digest cannot be decided, and the call is a `deny` naming the field and the earlier call (it is never read as absent), until that call is further back than the set reads; fields that are held, the action, who asked and the resource are read as before, and the call being decided is read whole. `Event.row()` writes a digest as `{"sha256", "size"}`.
- **A session's context is held to a count** (`agent_shield.aarm.context.SessionContext(limit=…)`, `ENTRIES_HELD`, set by the same `Shield(history=…)`): its last 10,000 entries; the oldest leaves, `lost` counts those that left and `anchor` is the hash the first one held follows, from which `verify()` checks the chain. No decision reads an entry — labels stay on the session, the counts go on, the drift is read over the latest 100 distances (`DISTANCES_HELD`, the most a document's `intent.window` may name) — so nothing is refused for it. A receipt's `context` and `view()` carry `lost` once an entry left. `entries` is a `deque` (was a list), `actions` and `results` are counted as entries are added. 100,000 actions weigh 5.9 MB (it grew without bound, about 590 bytes an entry).
- **A temporal set costs what its windows hold:** `evaluate` reads only the events the set reaches, from the latest back (it copied the whole history twice per decision). With 1,200 events in a five-minute window a set decides in 0.40 ms at any session length (0.63 ms at 6,000 events held, 5.6 ms at 206,000 before); over a 24-hour window, 2.4 ms at the worst (98.6 ms at 206,000 events before). Recording a call costs about 6 µs at any length, the oldest event leaving in one step.
- **The documents in force are a snapshot** (`agent_shield.saas`): `ManagedPolicies.snapshot()` answers the unexpired copy as a tuple and never asks IAM, so a decision opens no connection (0.3 µs; with an expired copy, a refusal in 30 µs where `in_force()` held the caller for IAM's whole answer). The copy is kept current behind the calls: `refresh()` pulls on a worker thread and tells who listens (`listen(on_change, on_unavailable)`), `watch()` polls every 30 seconds and sooner as the copy nears its expiry, `hold_socket(url)` pulls the moment ai-agents tells of a change that concerns the source (`SOCKET_EVENT`, `policies_socket_url`). **One source:** `IamPolicySource(iam_url, token, account_uid, agent_uid=…)` reads an account's documents or what applies to one agent (`shield_agent_policies_path`), its credential a value or a function read at each fetch; `concerns(told)` says whether a pushed change is about what it reads. `agent_shield.saas.tokens`: `account_of_token`, `deployment_of_token`, `expired`, `claims_of`, `subject_of`. A test decides with every connection refused.
- **A decision with large arguments costs a third of what it did:** redaction (`agent_shield.audit.redact`) puts a pattern to a text only when the text holds the letters the pattern needs — found by a search, where each of the eight patterns was tried at every position — and the result is the same, text outside ASCII included (a test holds 400 texts to every pattern put to the whole). Reading 2 kB with nothing to redact costs about 2 µs, was 80 µs, and a decision reads its arguments several times. A receipt's canonical form walks plain values by their exact type and is not checked twice when sealed; digests are unchanged (a test holds twelve kinds of value to the digests they had). `decide`, measured before and after: a send that asks with 2 kB of arguments 0.75 → 0.29 ms, a send allowed by a standing approval 0.51 → 0.25 ms, a read allowed 0.235 → 0.213 ms, the same with the chained file log 0.44 → 0.41 ms.
- **The file log reads its end once:** `ReceiptLog.append` took the chain's end from the file at every receipt — the last 64 kB read and parsed under the lock. A log now holds the receipt it wrote last and reads the file's end again only when the file is not as it left it (its inode, its size, its time of change): another process appended, or the log was started again. Several processes still keep one chain, checked by the tests that interleave two logs and start one again under a writer. `decide` with the chained file log: 0.44 → 0.26 ms.
- **A managed host's receipts reach the gateway from the Shield** (`agent_shield.saas.receipts`, standard library only): `ReceiptSender` sends a log's receipts to the Datalayer MCP gateway from a worker thread — batches of up to 100, in order, with the credential held at each request, from a cursor beside the log, so nothing is dropped by an outage, a restart or a shutdown (`flush`), and a refused receipt is counted with its sentence and not sent again. `SentReceiptLog` is the log that wakes it: a decision never waits for the gateway. `gateway_state` says what was sent, what waits and the last error; `gateway_base` reads the gateway's base from its MCP endpoint. Whether a host is managed and where its gateway is stay the host's to say.
- **Skills and guards by level live in the Shield** (`agent_shield.saas.permissions`): `Layer`, `EffectivePermissions` (`skill_refusal`, `withhold`, `denied`, `allow_lists`, `required`, `disabled`), `effective_permissions(layers)` — strictest level first, the agent's own layer the innermost — and `read_layers(iam_url, credential, account, agent=…)`, which reads them from IAM for an account or for one agent and refuses in a sentence what it cannot read (`PermissionsUnavailable`). Read when an agent is made and when a session starts, never on a tool call.
- **An agent is an agent:** the conformance report, the AARM components' report and the documentation say *native agent* for an agent that brings its own harness (Claude Code, Codex, Copilot and the others of the register), where they said *coding agent*: `### The native agent`, `Native agents admitted: …`, `The native agent's register entry: …`. A test reads the package and the documentation for the old words. **A receipt's role changes with it:** an agent run behind `agent-shield run` is named in its receipts with the role `native-agent` (was `coding-agent`), with no alias: a reader that filters receipts by role reads the new value; verifying a chain does not depend on it. The register's page, written from agentspecs, is unchanged.
- **An organization's owners and admins answer for its agents, and nobody else of it** (`agent_shield.approvals`): a request for an agent run as an organization waits on two roles in that account, `organization_owner` and `organization_admin` (`ANSWERING_ROLES`, `ORGANIZATION_ADMIN`). An ordinary member no longer answers, nor a holder of any other role: a request that names another role is refused when it is made (`checked`: *waits on its owners and admins*), and a role that is not one of the two is not read when an answer comes, whatever the request says. A policy may still narrow a request to one of the two. Nobody approves their own call, as before: an owner's or an admin's call waits on another of them. `tests/fixtures/shield_cases.json` holds the table both packages are held to.
- **Sessions are bounded per agent:** beside the 512 sessions a Shield holds, one agent holds 64 at most (`Shield(sessions_per_agent=…)`, `SESSIONS_PER_AGENT`, `SessionMediators.of_agent`). Its 65th is a `deny` in a sentence until one of its own is ended; the other agents start theirs. The count is of live sessions and costs one dictionary read at a session's first call.
- **A decision asks the authorizer nothing: its answers are fetched before, and an allow is reused for 30 seconds** (`agent_shield.decision`, `agent_shield.policy.authorize`). `await shield.ready(principal=…, run_as=…, agent=…, session=…, call=…)`, awaited before `decide` with the same arguments, asks the authorizer on a worker thread for each class of the call a document sends to one, and holds the answers (`HeldAuthorizations`, `Shield(authorizations=…)`): an **allow for 30 seconds** (`ALLOW_TTL`, was 300 and only read through an outage), so **a revocation bites within 30 seconds**; a refusal for 5 seconds (`REFUSAL_TTL`), read by the decision that follows and asked again at the next `ready`, so a grant is seen at the next call; never a refusal longer than an allow. An answer is held under the principal, the run-as account, the agent, the relation and the resource; 4,096 are held at most (`AUTHORIZATIONS_HELD`), the expired leaving first, then the oldest. `decide` reads what is held: with none held it is a `deny` saying so (it called the authorizer in line before, holding the event loop for IAM's answer). Calls that wait for the same answer wait for one question, and one whose turn comes after the answer was held reads it; `ShieldGate` awaits `ready` before it decides; `ready` never raises. Where an authorizer is asked in line (`authorize`, `hook_for`: the proxy in front of a native agent), an unexpired allow is reused without asking — it was asked at every action — and `AllowCache` is bounded (`limit`). `tests/fixtures/shield_cases.json` holds the timelines both packages are held to.
- **Receipts are signed under one key per session, with no round trip per receipt** (`agent_shield.aarm.receipts`, `agent_shield.saas.session_keys`, `Shield(session_keys=…)`). Where the agent's key is held by somebody else (IAM, in Vault), the Shield makes an Ed25519 key in memory for each session and has it certified **once** (`SessionSigner`, `certified`, `LocalSessionKeys`; on Datalayer `IamSessionKeys(iam_url, credential_now)`, which asks `POST /api/iam/v1/agents/{agent}/aarm/session-key`); it then signs that session's receipts itself. A receipt signed so carries the certificate (`sig.session_key`). **The verifier** (`verify`, `verify_one`, `certificate_problem`) checks, offline and with the agent's public keys alone: the receipt's signature under the session's key; the certificate's signature under the agent's key; that the certificate names the receipt's agent and session; that the receipt is dated within the certificate's life, 24 hours at most — a certificate read whole once per log, however many receipts it signed. A receipt signed directly by the agent's key verifies as before. The key is asked for by `ready` (once per session, off the loop, never for a session the Shield would refuse), for an hour (`Shield(session_key_seconds=…)`), replaced five minutes before its end, and dropped by `end_session`; `decide` asks for none and refuses a session that has none, or one whose key ended. What the agent's key signs for a certificate begins with a domain (`SESSION_KEY_DOMAIN`). A Shield now takes `signer=` **or** `session_keys=`, one of the two; its clock dates its receipts. `tests/fixtures/session_key_cases.json` holds a certificate, a chain and 20 cases both packages are held to, made from test keys (`tests/fixtures/session_key_fixture.py`).
- **Docs:** *Integrate a host* — the decision API, approvals and rules, for integrators.

## 0.2.42

- **Tests without the reactor:** the host-registration test checks the entry points, then skips where `datalayer_reactor` is not installed, as the plugin's group is added through the reactor's `add_lazy_typer`.

## 0.2.41

- **Faster `agent --help`:** the plugin lists `agent shield` (and `datalayer shield`, `reactor shield`) by its name and line through the reactor's `add_lazy_typer`; `agent_shield.cli` is imported when one of its commands runs. The host needs `datalayer_reactor>=1.5.12`.

## 0.2.40

- **A long receipt log no longer refuses every decision:** the end of the log is read in 64 KiB blocks, and a block that started inside a character (an em dash of a decision's sentence) failed to decode, so each action was denied with *the Shield could not decide it (UnicodeDecodeError)* until the log grew past it. The cut first line of a block is now dropped before the lines are read.

## 0.2.39

- **`agent-shield server`, not `serve`:** the proxy's server command (WebSocket and ACP Streamable HTTP, `--bridge` on a runtime's loopback) is `agent-shield server`; `serve` is no command and has no alias. Its messages, the docs (Server and registration) and the tests say `server`; the `[serve]` install extra keeps its name.
- **A layer read absent (version 0) is never removed:** nothing is sent, so a layer created since is never deleted without being read.

## 0.2.38

- **A layer is removed only at the version it was read at:** `agent-shield policies rm`, and unsetting a layer's last rule, send the version they read; a layer another owner changed meanwhile is kept, and the command says so (409), as a write already did.

## 0.2.37

- **A Python binding to Dogwood's reference interpreter (`bindings/dogwood-python`):** the distribution `datalayer-agent-shield-dogwood`, imported as `agent_shield_dogwood`, holds Dogwood 1.2.1 (Apache-2.0, `NOTICE`) in an abi3 module: `check` (findings with their line and column), `format`, `lower` and `replay` (verdicts, deciding rules, errors, events left out), typed, with the GIL released, sizes limited and a Rust panic an exception. It is optional and released on its own (`dogwood-v*` tags, `.github/workflows/dogwood-binding.yaml`): the Shield enforces with its own evaluator, with or without it.
- **`agent-shield dogwood`** asks the reference where that helps (`agent_shield.policy.dogwood_reference`): `check --reference` (with `--policy-schema` for the types), `replay --engine shield|reference`, and `compare`, which uses the binding when it is installed and the `dogwood` CLI otherwise or when `--dogwood-bin` names it. `compare` also says when both give a verdict by different rules, and takes a trace whose events do not all carry the same fields, such as the audit's.
- **Compared with the reference for the first time**, over its published examples, its regression corpus and generated sets. Fixed in the Shield's evaluator, to what Dogwood and Cedar say: two decimals are equal as numbers (`1.5` and `1.50`), two arrays as sets (order and repetitions aside), a null member is absent, and an entity is never equal to a string of the same text. The same holds for what a `count` or a `sum` takes as distinct.
- **Fixed in traces:** `datetime("…")`, `duration("…")`, `ip("…")`, `decimal("…")` and `null` are read (a trace holding one was refused), and Cedar is given decimals and entities as such, not as their text. Time points count the decisions, errors are indented, and `--format json` writes Dogwood's own names (`index`, `determining_rules`; before: `time_point`, `rules`). `replay` refuses a field the Shield's events do not carry (`check` warns) and an entity with parents, which it answered wrongly. `run_reference` is replaced by `Reference.replay`, where a decision with an error is a deny.
- **`scripts/dogwood_conformance.py`** also takes Dogwood's regression corpus and compares the deciding rules; `scripts/dogwood_differential.py` compares the engines over generated cases and times them.
- **The extra `dogwood`** installs the binding: `pip install 'datalayer-agent-shield[cedar,dogwood]'`. It is not in `all`.
- **A tool's decimal number is a decimal everywhere.** `0.5` in a call's input was a decimal to a temporal clause and the text `"0.5"` to a Cedar clause of the same policy; it is now `decimal("0.5")` to both, and `5.0` is the long 5 to both. A number Cedar cannot hold (more than four decimals) is its text to both. A Cedar clause that compared such an input with a string must compare it with a `decimal`.
- **Purchases:** an organization over its budget with no owner to ask is refused even when another organization, over its own budget too, has owners: those were asked in its place. `policies purchasing --amount` is read in the currency's own minor units (300 JPY was kept as 30000) and an amount with too many decimals is refused, not rounded. The page counts minor units from the same ISO 4217 table. In TypeScript, a purchase or an organization named like something every object inherits (`toString`, `__proto__`) no longer passes the budget.
- **One company, one name:** Python and TypeScript compare the names of a `connectionSettings` pin letter for letter alike (`Straße` is `STRASSE`), and an id is written with the digits 0 to 9 only.
- **The audit names each call:** `call` is the Shield's own key, on the rows of a call's decision, permission and end, beside the harness's `tool_call_id`. `dogwood trace` uses it, so the calls of a harness that uses its ids again are each in the trace. A deferred call that was denied is an `error` in the session's history and its trace, not a `request`.
- **Traces:** text after an event on its line is refused. `null` and decimal numbers are written as well as read. The schema written for a trace is what all its events say of each field: an empty list or a `null` in one event no longer hides or breaks the type another gives, and a field of two types is refused by name.
- **React:** switching a tool back on allows it at that level, its allowlist included (the switch could stay off). A choice of a few positions is one tab stop, and the arrow keys, Home and End move it.
- **CLI:** a crash never prints the values of local variables, where a key could be.

## 0.2.36

- `agent-shield about`: a shield with its check mark, drawn in blocks (plain ASCII where the terminal cannot), beside the name, the version, what the Shield does and the links to its docs and to datalayer.ai; under it on a narrow terminal; `--json` for the same as data.
- **One company per team (`connectionSettings`):** a layer rule `{"odoo": {"company": NAME or ID}}` pins the one Odoo company sessions under it work in: listing the companies answers only it, a switch is refused, another company's record is refused like an unknown one. Held on an organization's, a team's or an agent's layer, never a person's; a name is 1 to 128 characters, trimmed, an id a positive number; no other connection than `odoo`, no other setting than `company`. It only narrows: an inner layer names the same company or none (one id, or one name with case aside; a name and an id never agree). `agent_shield.policy.connections`, exported from `agent_shield.policy`: `connection_settings_rule(value, scope=None)` (`ConnectionSettingsRefused`), `same_setting`, `pinned_setting(rules_of_layers, server, key)` and `pinned_company(rules_of_layers)` (the pin, `None`, or `SettingsDisagree` when two layers disagree), `settings_widening(rules, above, *, lower, level)`, `CONNECTION_SETTINGS_RULE`, `CONNECTION_SETTINGS`, `CONNECTION_SETTINGS_SCOPES`, `SETTING_MAX`. `agent_shield.saas.layers` checks the rule per level (`RULES`, `RULE_SAYS`, `checked`). `agent-shield policies company NAME-OR-ID --org|--team|--agent` (`--clear`, `--dry-run`, `--yes`), and `set`/`unset connectionSettings`. In TypeScript: `connectionSettingsRule` (`ConnectionSettingsRefused`), `sameSetting`, `pinnedSetting`, `pinnedCompany` (`SettingsDisagree`), `settingsWidening`, and `ToolRules.connectionSettings`.
- **The shared accounting case:** two team examples, `accounting-company-a` and `accounting-company-b`: each pins its sample company, allows five tools (`odoo_list_companies`, `odoo_get_context`, `odoo_accounting_list_invoices`, `odoo_accounting_get_invoice`, `odoo_accounting_post_invoice`) and asks a person before an invoice is posted (`COMPANY_A`, `COMPANY_B`, `COMPANY_TOOLS`, `POST_INVOICE`). `tests/test_accounting_shared_case.py` holds the case end to end: one owner, two teams, one collaborator each, one shared agent; each person's verdict and the level that decided it, the company each session resolves to, every refused pin, a battle of calls with hostile tool names, the same calls through the AARM mediator with signed receipts, and the CLI. The documentation's *Policies by level* has a section *One company per team*.

## 0.2.35

- **`agent-shield policies`:** the policy layers of the signed-in person on Datalayer, their own, their teams' and their organizations': `ls`, `rules`, `show`, `in-force`, `assign` (an example or a file, `--merge`), `tool` (allow, ask, deny, inherit), `set` and `unset` (every rule a layer holds, a document read from a file), `purchasing`, `rm`. Each change is checked before it is sent, shown, and replaces the version that was read (`agent_shield.saas.layers`).
- **Policy examples:** `agent-shield policies examples ls`, `show` and `create` write thirteen layers to start from (`agent_shield.policy.examples`): the accounting case (the owner's organization, the team Collaborators before and after the grant), two purchasing rules, an organization's ceiling, a team's budget, a person's own rules, the Shield's document for an organization and for a team, the accounting case in Dogwood, and two agents' own layers.
- **A policy per agent:** a fourth layer, the agent's own, written by its owner and changed at launch or while it runs. An agent runs for one entity, a team (the organization's layer, then the team's), an organization (its layer) or a person (their own layer), and its own layer comes last: it only narrows. `tool_layers(person_uid, *, organization_uid="", team_uid="", agent_uid="")` ends with `("agent", agent_uid)`; `LEVEL_AGENT`, and `LEVELS_STRICTEST_FIRST` (organization, team, personal, agent); in TypeScript `LEVEL_AGENT`, `toolLayers(person, { agentUid })` and `layerWords('agent')`. `agent_shield.saas.layers` keeps the scope `agent` (`AGENT`, `SHIELD_SCOPE`): no purchasing rule, and a Shield document that says `scope: session`; `Layers.in_force_for_agent(agent_uid)` reads what applies to one agent. `agent-shield policies show|assign|tool|set|unset|rm --agent UID` and `in-force --agent UID`; the agent is named by its uid and IAM decides who may write its layer. Two examples: `accounting-agent` (the Accounting Agent never posts, whoever talks to it) and `agent-read-only`.
- **`agent-shield dogwood`:** Dogwood's own files read with the Shield's parser and evaluator (`agent_shield.dogwood_cli`). `check FILE.dw` gives each problem and warning (the grammar, each broken AgentCore quota, the lowered Cedar's own check with `cedarpy`) and the counts of policies, temporal clauses and operators, exit 2 on a problem, `-` for stdin, `--format json`. `lower` prints the standard Cedar. `replay --trace trace.log` decides each request of a Dogwood trace and prints Dogwood's verdict lines (`@<ts> (time point <n>): ALLOW|DENY  [rules: …]`, `error: …` for a deny that failed closed), or `--format json` (`{"verdicts": [{"timestamp", "time_point", "verdict", "rules", "errors"}]}`), exit 0 even on a deny. `trace --audit --session --out` writes a session of the audit as a trace. `compare --trace --dogwood-bin` runs `dogwood replay … --format json` and the Shield on the same inputs, writing the Cedar schema and the event schema Dogwood needs when they are not given (`--keep DIR` keeps them), and prints each disagreement (exit 1), or exit 2 when the CLI is missing. `use FILE.dw --mode enforce|log_only` (`--clear`) sets the local document's `dogwood` section, validated first. `assign FILE.dw --org|--team|--agent` (`--clear`, `--dry-run`, `--yes`) puts the set into a layer's Shield document, created with its scope when the layer has none, its other sections kept, shown and confirmed as every `policies` change; `--me` is refused. `agent-shield run` and `serve` take `--dogwood FILE.dw --dogwood-mode enforce|log_only` for one run, refused when a document already holds a set (and, for `serve`, with `--bridge` or registered).
- **Dogwood's trace format in the package:** `agent_shield.policy.dogwood_trace` reads and writes traces (`parse_trace`, `trace_line`, `literal`, `plain`), decides one (`replay`, `Verdict`), writes the Cedar schema Dogwood validates against (`cedar_schema`, `trace_schema`) and AgentCore's event schema (`AGENTCORE_EVENT_SCHEMA`), runs the reference CLI (`run_reference`, `verdicts_of_lines`) and writes the audit as a trace (`trace_of_audit`, `AuditTrace`). `scripts/dogwood_conformance.py` uses them and keeps no copy.
- **A decision's audit row names its Cedar call:** `tool_call`, `permission` and the Shield's own `fs_read`, `fs_write` and `terminal` decision rows carry `cedar` (`principal`, `action`, `resource`; never the input), so the audit replays as a Dogwood trace.
- **The example `shield-dogwood`** (organization): the accounting case in time, a Shield document whose `dogwood` set posts an entry only once the session drafted it within the hour, and at most ten an hour (`ACCOUNTING_DOGWOOD`, `DRAFT_ACTION`, `POST_ACTION`, `POSTS_AN_HOUR`). `dump_yaml` (`agent_shield.policy.files`): a text of several lines, such as a set, is written as a `|` block by `dump_policy`, `examples show` and `create`.
- **The Dogwood set in TypeScript and React:** `dogwoodFormOf`, `dogwoodProblems` (an empty set, unbalanced brackets or quotes, a policy that does not start with an annotation, `permit` or `forbid` or does not end with `;`, more than 20 temporal policies, more than 3 temporal operators in one, a window over 24 hours or in another unit than s, m, h or d, `||` in a temporal block), `dogwoodSummary`, `dogwoodSummarySentence`, `withDogwood`, `dogwoodOf`, `withDogwoodExample`, `DOGWOOD_EXAMPLE`, `MAX_TEMPORAL_POLICIES`, `MAX_TEMPORAL_OPERATORS`, `MAX_WINDOW_SECONDS` (each package's tests read the other's numbers); `DogwoodPolicyForm` (controlled: `value`, `onChange`, `errors`, `readOnly`, `disabled`, `example`) and `DogwoodSetSummary`.
- **The group is `shield` in a host CLI:** `datalayer shield …` and `reactor shield …` (before: `agent-shield`), and now `agent shield …` through the `agent.cli` entry point.

## 0.2.34

- **The tool and purchasing rules in TypeScript:** `@datalayer/agent-shield` carries `agent_shield.policy.tools` and `agent_shield.policy.purchasing` as framework-free models with the same refusals and decisions: `toolLayers`, `layerSays`, `toolVerdict`, `editedRules`, `layerTools`, `isDestructive`; `purchasingRule` (`PurchasingRefused`), `supplierRefusal`, `periodBounds`, `subjectOf`, `ledgerReserved`, `ledgerSettled`, `ledgerTotals`, `purchaseRefusal`, `decidePurchase`. Their tests take the Python tests' cases.
- **A page's model of them:** the purchasing form (`formOf`, `formProblems`, `ruleOf`, `withPurchasingRule`, `purchasingRuleOf`), the rule in sentences (`ruleSentences`), money in minor units (`parseAmount`, `formatMoney`), the owner's reading of a period (`PurchasingReading`, `periodLabel`, `spentRatio`, `spentRows`, `statusWords`); for tools, `toolEntries` (each tool's own word at a level and what applies, by whom), `ownDecision`, `decidedAbove`, `layerWords`, `toolTitle`, `TOOL_DECISION_WORDS` (deny reads *Off*).
- **React components, `@datalayer/agent-shield/react`:** `PurchasingPolicyForm` (controlled: `value`, `onChange`, `errors`, `readOnly`, `disabled`), `PurchasingRuleSummary`, `PurchasingThisPeriod`, `PurchasingOrders`, `ToolDecisionEditor` and `ToolDecisionRow` (allow, ask or off per tool at one layer, who decided, locked when a stricter layer did), with `ChoiceSwitch`, `LockedBy`, `Chip` and `SectionTitle`. They fetch nothing and open no other page; drawn with Primer and `@datalayer/primer-addons`, they follow the page's theme. `react`, `@primer/react`, `@primer/octicons-react` and `@datalayer/primer-addons` are optional peer dependencies: the main entry needs none of them. Tested with Vitest in jsdom (`npm run test:react`).
- A documentation page, *Components for your pages*.

## 0.2.33

- **Tools per person, per tool:** `agent_shield.policy.tools` decides an MCP gateway's tool calls from the layers that govern the caller, the organization's, its team's, then the person's own (`tool_layers`). Each layer says *allow*, *ask* or *deny* of a tool through `toolDenylist`, a non-empty `toolAllowlist` and `approvalPolicy` (by name, or the `destructiveHint` sentinel for a destructive tool, which only that layer's own per-tool `allow` lifts) (`layer_says`); the strictest word of the layers wins, credited to the first layer that said it, and a tool no layer names gets the default (`tool_verdict`, `ToolVerdict`). An `approvalPolicy` entry other than `ask` or `allow` raises `ValueError` rather than being read as *allow*. `edited_rules` changes one tool's word in a layer and nothing else (`inherit` clears it); `layer_tools` lists a layer's words by tool; `is_destructive` reads a tool's hint or a list.
- **Purchasing:** `agent_shield.policy.purchasing` holds an organization's `purchasing` rule, a budget per UTC day, week or month counted per person or for the whole organization, suppliers `any` or `listed` (one domain or several), `within_budget` `ask` or `allow`, `over_budget` `refuse` or `ask_owner`. `purchasing_rule` validates a rule in sentences (`PurchasingRefused`); `supplier_refusal`, `period_bounds` and `subject_of` read it; `ledger_reserved`, `ledger_settled` and `ledger_totals` count a budget's ledger (a waiting purchase held once for 24 hours, released when declined, counted once when bought); `decide_purchase` decides one purchase from the rules, its amount, currency and merchant and whether it fits each budget (`supplier_not_approved`, `not_the_budget_currency`, `over_the_budget`, `ask_owner`, `ask_person`, `allow`), and `purchase_refusal` gives the refusals that need no budget counted. A ledger refuses an amount that is not a whole, non-negative number of minor units: a negative hold would have made room in the budget for every other purchase.
- A documentation page, *Tools per person, and purchasing*, with the accounting example the tests play end to end (`tests/test_accounting_case.py`).

## 0.2.32

- **A reused tool call id is decided afresh:** since 0.2.28 the proxy kept the mediator's decision by the harness's tool call id, so a harness that starts its counter again each turn (`c1`, `c4` in every turn) had a later call decided by an earlier call's answer: a command a person approved once ran unasked a turn later, and a permission request for another tool or other arguments under a running call's id took that call's decision. A call is now one turn's: the proxy gives each a key unique within the session (`Call.key`) and keeps the mediator's outcome, the count and the session's history under it. A notification or a permission request is about the running call only in the same turn, before the call's `completed` or `failed`, when it contradicts nothing the call was decided on (its kind, tool, path, command, URL and each argument it shares); a permission request keeps the call's decision only when it adds no argument. Anything else is a new call, decided with its own receipt. A duplicate delivery of the same call is still one decision. `SessionState.begin_turn()` starts a turn (`run_turn` calls it); `ShieldProxy.ask_person` takes the call's `key`.

## 0.2.26

- **The firewall resolves a rule's hosts at once:** `Controller` looks up to 16 hosts in parallel, each as a fully qualified name (`example.com.`), which a pod's resolver (`ndots:5`) answers without trying its search domains first. A runtime's start waits for the firewall to apply the agent's rule; one lookup after the other, an agent's thirty hosts took most of that wait.

## 0.2.25

- **The conformance report names its domains and frameworks:** `Assessment.to_json()` (and so `ConformanceReport.to_json()["assessment"]`) carries `domains`, the standard's domains in its order as `[{"id", "name"}]` (`{"id": "A", "name": "Data & Privacy"}` for AIUC-1, `{"id": "4", "name": "Context of the organization"}` for ISO/IEC 42001), and `frameworks`, each crosswalked framework's id → its name (`{"eu-ai-act": "EU AI Act", …}`), both read from the agentspecs standard assessed. A control still carries only its domain's id and its crosswalks by framework id; a reader of the JSON looks the names up in the report and keeps no copy of the catalogue. `Assessment` takes `domains` and `frameworks` (required); `merge_assessments` keeps the first deployment's; `domains_of(standard)` gives the pairs. The Markdown report reads its domain headings and crosswalk names from the assessment.

## 0.2.24

- **`cluster_ranges` is validated when the base layer is read** (Copilot review of 0.2.23): it must be a list of IPv4 networks, each normalized (`203.0.113.9/24` becomes `203.0.113.0/24`, an address becomes a `/32`). A string (`"203.0.113.0/24"` was read as its characters), a malformed network (`203.0.113.0/typo`), a non-string item or an IPv6 network (the firewall's rules are IPv4) raises `ValueError`, so `firewall compile` and the controller refuse the base layer (`AGENT_SHIELD_FIREWALL_BASE is not a base layer: …`) instead of ignoring the range and letting a spec host's answer in it through, or writing an invalid destination under `*`.

## 0.2.23

- **DNS rebinding guard in the firewall:** a spec host's answers are filtered before any rule is written. An address in a private, loopback, link-local (the metadata address 169.254.169.254 among them), shared (100.64/10), multicast or reserved range, an IPv6 answer (unique-local and link-local included), or an address in the cluster's own networks is dropped, and said: in the controller's log (`<host> resolved to <addresses>, not a public address; dropped`), in the `firewall` row and `applied.json` (`non_public`). A host left with no public address gets no rule (`<host> resolves only to non-public addresses; it gets no rule`, `non_public_only`). The same holds at each refresh, so a public name that later resolves into a private range never reaches it. The base layer's addresses are never filtered: the platform's own endpoints can be private by design. `firewall compile` says the same on stderr.
- **`cluster_ranges` in the base layer** (optional): the cluster's pod and service networks, when the platform knows them. They are never a spec host's address, and `*` (or `*:port`) refuses them as it refuses the non-public ranges.
- `agent_shield.firewall.is_public_address(address, also_private=())`: the check the filter uses.

## 0.2.22

- **Comments, docstrings, docs and this changelog without references to internal planning documents:** the bracketed item ids and document names are gone and the sentences are kept. Descriptions only: the policy schema's descriptions (`schema/policy.schema.json`, the TypeScript types), two CLI help lines and a conformance map's sentence follow; nothing decides differently. `agent_shield/policy/dogwood.py` and the schema are again byte for byte what agentspecs carries.

## 0.2.21

- **`*:port` in a firewall rule:** any public address on that TCP port only, beside other entries (`egress: ["*:80", "*:443"]`, the web and nothing else). The non-public ranges stay refused on that port, and no rule accepts every port; `*` alone keeps meaning every port. A ceiling of `*:443` holds each entry asked to port 443 (`*` asked becomes `*:443`, a host with no port `host:443`), and `*:443` asked under a ceiling of hosts is each host on 443. `firewall check` says the ports. The schema, the TypeScript types and the documentation follow.

## 0.2.20

- **The line a listing shows beside a command** is one sentence ending with a period, and does not open with the command's name: `agent-shield` is listed in `datalayer --help` as "A runtime firewall for every agent."; `firewall`, `firewall check`, `firewall compile`, `serve`, `setup`, `uninstall` and `upgrade` follow, their explanation staying in each command's own `--help`.

## 0.2.19

- **A `temporal { … }` block inside a plain `when` or `unless` clause** is read, as Dogwood's temporal subexpressions are: each block is lowered to its own `context.dogwood` slot in the clause's Cedar text, beside Cedar's `&&`, `||` and `!`, and counts toward AgentCore's quotas. Such a set was refused before.
- **An organization's policy compiled for AgentCore Policy**: `agent_shield.policy.agentcore.compile_for_agentcore(policy, gateways, tools=)` turns an organization document into the policies of one AgentCore policy engine, one statement per policy and Gateway, each named `dl_<what>_<gateway suffix>`. The document's `dogwood` set is carried in AgentCore's names: `AgentCore::Action::"<target>___<tool>"` actions, `AgentCore::OAuthUser` principals, the resource `AgentCore::Gateway::"<arn>"` (an open resource scoped to it), and `eventResource: resource` on each temporal predicate. A policy that names only the Shield's own actions stays the Shield's, said in a note. The first rule decides every call when no rule is conditioned: *do it* permits every call (or lets the set decide), *leave it to me* forbids every call. The hard `tool_calls` threshold becomes a count for each Gateway tool named. The model budget, the spend, the terminals and the bytes written stay the Shield's. What a Gateway cannot see is refused, every part in one sentence (`AgentCoreRefused`): rules on class, kind, workspace side, path or command; *ask me first*; context outside `context.input`; principal attributes; agent or deployment principals; a document that permits nothing. AgentCore's quotas are held over everything the engine holds. A temporal statement's `definition` is `policy` (Dogwood), a plain one's is `cedar`.
- **`rate_limits`**: an organization document may carry `rate_limits: {requests, tokens, connections}`, each `{rate, per: second|minute}`: what each person may use through the organization's AgentCore Gateways. A team or session document that carries it, or an empty section, is refused. `gateway_rate_limit(rate_limits, authorizer_type)` gives the `BatchPutGatewayRateLimits` entry (`datalayer-per-user`, counting a person by `$.context.jwt.sub` or `$.context.iam.principal`). The Shield itself does not count them. The schema, the TypeScript types, the policy reference and *Cedar and Dogwood* follow.

## 0.2.18

- **The `cedar` authorizer**: a Cedar policy set behind the AuthZen port, decided in process by `cedarpy` (Cedar 4, the new `cedar` extra): `authorizer: {cedar: {policies: <text> | <path>.cedar}}`. The entities come from the call: the principal `Datalayer::User::"<subject>"` (`Datalayer::Agent`, `Datalayer::Deployment`) with `org_uid`, `app_uid` and `agent_uid` as attributes; the action `Datalayer::Action::"<server>___<tool>"` as AgentCore names a Gateway's tools, the Shield's own `shield___<kind>`; the resource `Datalayer::Runtime::"<runtime>"` (`local` standalone); `context.input` the tool's arguments, beside `class`, `kind`, `path`, `inside`, `command`, `url` and `target`. Deny by default, a forbid overriding any permit; without `cedarpy` every request is a deny that says so. `agent_shield.policy.cedar`.
- **Dogwood temporal policies**: the policy document gains `dogwood: {policies, mode}` — a Dogwood policy set (Cedar, and `when temporal` / `unless temporal` over the session's events, AgentCore Policy's language) deciding every classed action. `agent_shield.policy.dogwood` parses the documented grammar (`formerly within`, `previous within`, `since within`, `!`, `&&`, `exists`, `tp`, `count` and `sum` with distinct domains, comparisons with `+ - *`, predicates on `request` / `response` / `error` events over `input.*`, `output.*`, `eventPrincipal`, `eventResource`), holds AgentCore's quotas as a document is read (20 temporal policies, 3 temporal operators in one, a 24-hour window at most) and lowers each temporal clause to a boolean `context.dogwood` slot; `agent_shield.policy.temporal` computes the slots over the session's `EventLog` — the current request counted — and `cedarpy` decides the lowered set. The proxy feeds the log: each decided call a `request` (an `error` when refused, by the policy or by the person), each that completed a `response` with its output, each that failed an `error`; 24 hours kept. An enforced deny wins over any Rule; `log_only` decides, records (`Decision.temporal`, the audit rows' `temporal`) and lets the action through. Not read: macros and information providers. Tested on Dogwood's published examples and AgentCore's with their expected decisions.
- **`agent-shield policy export --dogwood <document> [--tool <server>___<tool>]`**: a document's rules (first match wins: *do it* a permit guarded by the earlier rules; *ask* and *deny* not permitted) and its hard `tool_calls` (a count per tool), `model_tokens` and `spend` (running sums over `shield___model` requests) as a Dogwood policy set; soft thresholds are said in comments, a rule on commands or a glob with `?`/`[` is refused. A round-trip test holds that the exported set decides as the document does on the same events.
- `Action` gains `tool` and `input`, `Context` gains `runtime`, `history` and `now`, `Decision` gains `temporal` and `decided_by: dogwood`; the AuthZen request's context carries `inside`, `tool`, `input` and `runtime` when set. The schema, the TypeScript types and the policy reference follow; a documentation page, *Cedar and Dogwood*.

## 0.2.17

What 0.2.16 carries: its tag never published, because the npm package still said 0.2.15.

## 0.2.16

- **The organization's ceiling on the firewall**. The policy document gains `firewall: {egress, ingress}` (`FirewallCeiling`), the most any agent of an organization may be granted, in the grammar of `policy.shield`. It is an organization document's alone: a team or session document that carries it is refused. `schema/policy.schema.json` carries it.
- `agent_shield.firewall.bounded(rules, ceiling)` holds an agent's rules to a ceiling, the strictest winning: `*` in the ceiling allows anything public; otherwise an exact host holds against the same host, an address or CIDR as far as a ceiling CIDR covers it, a port against the same port (an entry with no port narrowed to the ceiling's); the rules' `*` becomes the ceiling's entries; `platform` always stays in ingress; no ceiling leaves the rules as they are. `bounded_by(rules, ceilings)` applies several in turn, and `organization_ceilings(policies)` reads them from the documents in force.
- **The firewall's rows to OTEL**. `firewall watch` sends each `connection` row as a `shield.firewall.connection` span and each `firewall` row as a `shield.firewall.apply` span, once `configure_export` has set the tracer provider, each a root of its own: `shield.decision` (`allow` or `refuse`), `shield.rule`, `shield.destination`, `shield.host`, `shield.port`, `shield.protocol`, `shield.source`, `shield.repeated`, and `datalayer.runtime_uid` from `$AGENT_SHIELD_RUNTIME_UID` or `$DATALAYER_RUNTIME_ID` (`agent_shield.firewall.export`). `--no-export` turns them off. A `connection` row carries the destination's `port`.
- **Breaking:** `EchoingAuditLog` is replaced by `FirewallAuditLog(echo=, export=, runtime=, persist=)`.

## 0.2.15

- **The PAP company role on draft 0.4** (`agent_shield.pap`, the `pap` extra): it runs on the PAP SDK 0.32 (`personal-agent-protocol>=0.32.0,<0.33` in the `pap` and `test` extras; 0.2.14 capped it at `<0.27`), the SDK every Datalayer service is on. Operations v2: there is no operations endpoint any more. An action that needs the person's approval is refused with `403 approval_required` and the operation, the person approves that revision, and the same request with the approval (or a conversation message carrying it) performs it — through the Shield, decided by the company's policy first.
- What a personal agent sees of the policy: *do it* performs and answers the result; *ask me first* holds the operation as being performed — the request with the approval is answered `503` with `Retry-After`, a conversation is told it is still being done — until a person of the company releases it (performed then, settled, and the same request answers what it came to) or refuses it (settled as failed, nothing changed); *leave it to me* fails it in the policy's sentence, nothing changed (`422 action_failed` at an API).
- **Breaking for a host of the role:** the `settle` callback of `CompanyShield.release` and `CompanyShield.refuse` is called `settle(operation_id, result, succeeded)` — what the SDK's `CompanyService.settle(operation_id, result, succeeded=...)` takes — with an `ActionResult` from both (a refusal's carries the reason); `Settle` names that type. A revision is the SDK's opaque string (`ReviewTicket.revision: str`), and an operation approved signed out is held with `account_id=None`.
- A released operation whose action fails partway (`OperationFailed`) is settled as failed with what it changed, its ticket `failed` and audited so, and is never performed again; one whose outcome is still unknown (`OperationOutcomeUnknown`) stays held, to be released again.
- The SDK picks one executor per action: `ShieldCompanyPlugin` contributes the shielded executor in place of the application's for each action it names, so the application's own executor for that action must not be contributed beside it.
- The tests follow (`tests/test_pap_company.py`, `tests/test_pap_over_the_protocol.py`): over the protocol, an exchange asked for at the company's API is refused with the operation, held, released and answered; one approved in a conversation is held and refused by a person.

## 0.2.14

- **The firewall** (`agent_shield.firewall`, `agent-shield firewall`). An agent's network rule is said in its spec under `policy.shield` — `egress` (`*` alone for any public address on any TCP port, or exact hosts, `host:port`, IPv4 addresses and CIDRs with an optional port) and `ingress` (`platform`, `*`, addresses or CIDRs with the agent's port) — validated by `FirewallRules`, whose JSON Schema is published as `schema/firewall.schema.json` (`firewall_json_schema()`, `agent-shield firewall schema`). A private or reserved address is never an agent's to ask for, and a wildcard host is refused with the reason (a firewall sees addresses, not names; `network.fetch` stays the name-level list).
- The Shield enforces it: the platform's **base layer** (DNS, its own endpoints at their resolved addresses, the metadata address always refused) and the agent's rules compile into the `SHIELD-EGRESS`, `SHIELD-INGRESS` and `SHIELD-REFUSE` chains, applied in one `iptables-restore --noflush` commit and hooked once from `OUTPUT` (and `INPUT` when ingress is enforced). A re-apply swaps the chains whole; a refused apply keeps the previous rules. Spec hosts are resolved where the rules are applied, again on a refresh, and a host that resolves to nothing is refused and said.
- The Shield records it: every new connection a rule allows or refuses goes to `NFLOG` group 7, the controller reads it back from `nfnetlink_log` and writes a `connection` audit row (allow or deny, the rule, the destination and its host), repeats folded within 60 s into the next row's `repeated`; each apply writes a `firewall` row. Both events join the audit's vocabulary.
- `agent-shield firewall check | schema | compile | apply | watch`: `watch` is a sidecar's daemon — apply the base (from `--base` or `$AGENT_SHIELD_FIREWALL_BASE`), write the ready file a startup probe waits on, apply the rules file whenever its content changes, resolve again, record. A rules file `{"revision": …, "shield": {…}}` has its revision echoed in `applied.json`, or in `refused.json` with the reason when it is refused (the previous rules stand), so whoever wrote it knows when it holds. Each audit row is also written to stdout as one JSON line, and `--no-audit-file` keeps it there only (`AuditLog(persist=False)`), so a sidecar grows no file. `apply` and `watch` need `NET_ADMIN` in the namespace they change.

## 0.2.13

- A command line that deletes is classed **delete**, whatever kind the harness called its tool: `rm`, `rmdir`, `mv` (it replaces what is at its target), a truncating `>` (`>>`, `2>&1` and `/dev/null` are not), `git clean`, `git reset --hard`, `git checkout --` and `find -delete` (`DELETING_COMMANDS`, `deleting`, `command_class`). Before, a harness running `rm` through its own shell tool was an `execute`, and an application's *leave it to me* on deleting never saw it; the Shield's own terminal is classed the same way.
- A tool call streamed before its input is whole is decided again once it is. Claude Code's adapter says a Bash call as *Terminal* with no command while the model streams its input, then refines it with a `tool_call_update` that carries the command: the first notification was decided on nothing — no rule on commands could match, and the record never learnt what ran. The refinement is now decided with the command (or the path, or the URL) it brings, a row written for it, the completion row carries the command, and a deny ends the turn (the harness runs its own tool, so nothing else can stop it).
- The conformance report's *The Shield* section counts the sessions' history apart from the decisions: how many sessions were swapped to another agent, cloned, exported and imported over the period (`ShieldSection.history`, the record's `swapped`, `cloned`, `exported`, `imported` rows), said in its own lines and in *What changed since the last report*; never counted as decisions.

## 0.2.12

- A file action whose path the request does not carry yet asks the authorizer about the workspace. Claude Code's own Write and Edit ask permission as *Preparing file…* (kind `edit`, no path, no command), and `request_for` made that a `session:<id>` resource, a type the platform's OpenFGA model does not have: every such ask was answered *invalid relation: type 'session' not found*, which the Shield rightly took as *could not be reached* and refused — so, on Datalayer, Claude Code's first write was always refused. A read, write, execute or delete with no path and no command now asks about the workspace it acts in (`workspace:<root>`, the relationship the platform writes); `session:` stays for a class with no workspace relation.

## 0.2.11

- One turn is one `shield.turn` span. 0.2.9 opened the span inside `ShieldProxy.prompt`, so a host that is the proxy and already opens the turn's span with its own attributes (agent-runtimes' `ACPAgent`) exported two spans for one turn, the proxy's nested in the host's. `prompt` now opens the span and runs `ShieldProxy.run_turn`, which a host with its own span calls instead; the stop reason goes on the current span (`tracing.turn_ended`).

## 0.2.10

- A registered Shield's telemetry is filed under an account: the exported resource names the token's subject (`datalayer.user_uid`) and the organization it counts for (`datalayer.usage_account_uid`). Before, Datalayer's observability received the spans and counts and filed them under no account, so nobody could read them back. `tracing.export_resource`, `tracing.subject_of_token`.

## 0.2.9

- Each prompt through the Shield is a `shield.turn` span with how it stopped (`shield.stop_reason`), the turn's own rows its events: a registered `serve` or `run` now exports its turns to Datalayer's observability, beside the counts it already sent.

## 0.2.8

- A harness that writes with its own tool (Claude Code's Write and Edit: the diff shown, then a permission asked, never `fs/write_text_file`) is held to `bytes_written`: the permission is decided with the size of the diff the tool call carries, or the one its earlier update showed; an allowed write counts toward the limit, and a write over the hard limit is refused in its sentence and ends the turn. `test_bytes_at_permission.py` (2).
- A limit refused at a permission ends the turn, as on the tool call's own notification.
- The agent is handed `SHELL` when the Shield's environment has none (a container): Claude Code refuses to run a command without it. The command is still decided at its permission.

## 0.2.7

- Docstrings, comments, the policy schema's descriptions, the docs site and this changelog no longer cite private design-note sections or decision numbers; they say what the thing is. The refusal sentences are unchanged since 0.2.6's successor commit (no decision number in them).

## 0.2.6

- The registered standalone proxy lends PAP: `agent-shield run --pap <company> -- <agent>` lends the gateway's `pap` toolset at that company as the MCP server `pap_<domain>` (`?only=pap&pap-company=<domain>` on `$DATALAYER_MCP_SERVER_URL`, else `https://mcp.datalayer.run/mcp`), reached with the registered Shield's own token — made at each session, so a token near its end is exchanged first, and written nowhere. It is held to the policy's `mcp.allow` like any lent server, so a flag never lends what the policy does not; local-only, or not allowed, `run` refuses before the agent starts, in a sentence. The harness's own fetch to that company is refused. `ShieldProxy(own_servers=…)`, `registration.pap_servers`, `pap_server_name`; `test_pap_standalone.py` (5).
- The docs site's generated pages at the package's version, the register page listing the *listed* tier, and no *Not built* line naming a built part.

## 0.2.5

- The Shield section of the conformance report says **what changed since the last report**: `build_report(..., previous=<the last report's JSON>)` — the policies by level (new, gone, its version, its rules, its limits), a scope newly permitting more than the organization, the Validate gate, each count that moved (decisions, decided by, answers, limits reached), the coding agent; *No earlier report to compare with* without one, *Nothing changed since the last report* when nothing did. In the JSON (`shield.changed`) and the Markdown and Lexical exports. Tests in `test_conformance_map.py`.
- `IamAuthorizer` held against a fake IAM over HTTP: the route and the bearer, read at each question; IAM's sentence on a deny; a 403 or a 503 a deny naming `openfga-through-iam`; an allow honoured through an outage until it expires. `test_iam_authorizer.py` (7).

## 0.2.4

- The audit's credential shapes start a token, never the middle of an identifier: a random id such as a PAP operation's (`…-sk-…`) was redacted now and then, losing the operation from the record (found by the v0.2.3 release run, whose tests failed on it; 0.2.3 was tagged and never published). Tests in `test_workspace_and_audit.py`.
- Everything listed under 0.2.3.

## 0.2.3 (tagged, not published)

- Authority across the chain: the execution credential a caller hands in `_meta.datalayer.credential` is withheld from the agent (`"credential": "withheld"` at `session/new` and every prompt), becomes the `Authorization` of every lent HTTP MCP server — so the gateway decides the agent's calls and every sub-agent's alike — a stdio server is refused with it, and a prompt under another credential than the session was lent with is refused in a sentence. The audit writes *lent*, never which. `agent_shield.acp.credential`; `test_credential_chain.py` (5).
- A terminal's output is pushed to the client while its command runs: the terminal is the Shield's, so the client cannot ask it for its output; the proxy pushes it whole on its own row (`tool_call_update`, `in_progress`, the terminal's reference beside a text block) every 0.2 s while it grows, and once more `completed` when the command ended, before the agent's `terminal/wait_for_exit` or `terminal/release` is answered. `TerminalRun.received` counts every byte read. `test_terminal_stream.py` (2).

## 0.2.2

- A stdio agent that exits before answering fails the request at once, `ChannelRefused` naming its exit code (*the agent exited (code 3) before answering initialize*), where the SDK's request waited for ever and the caller its own timeout — found by a drill (`agent-shield run` with no policy exits).

## 0.2.1

- `serve` reads a binary WebSocket frame as UTF-8 NDJSON, a message a line — what marimo's agents panel writes (use-acp's ndJsonStream): marimo's panel stayed on *Initializing agent…* against 0.2.0, and completes a shielded turn with this.
- The register refuses, at `setup` and `run`, a harness of agentspecs' listed tier in the sentence *listed, not drilled yet* (the long tail of the ACP agents page, registered with its documented command and its terms) and an organization's own `org-…` harness, which is served on Datalayer only, where its organization's catalogue holds it and its policy admits the reviewed command. agentspecs 0.0.107.

## 0.2.0

External authorization and PAP through the Shield (the client
side; 16 October 2026). **The schema changed** — the
document gains `authorize:` and `authorizer:` — so IAM and agentspecs follow (agentspecs
0.0.105 carries it):

- `agent_shield.policy.authorize`: the authorizer port — `authorize(subject, action, resource, context)` in the OpenID AuthZen evaluation shape; the contributions `local` (grants as
  patterns in `agent-shield.yaml`), `authzen` (any evaluation endpoint), `openfga` (an
  organization's own, at its check API) and `opa` (Open Policy Agent, the request as its
  `input`; proved against a real OPA 1.9.0); the port's rules: a deny wins over any Rule, an
  authorizer that cannot be reached is a deny naming it, allows cached until they expire and
  honoured through an outage, denies never cached, no authorizer configured is a deny for
  every class a policy lists — never a fail-open. A by-hand mutation pass killed 7 of 7
  mutants of the precedence.
- The policy's `authorize: [classes]` (empty for a local-only Shield; Datalayer's documents
  name the classes its relationships decide) and `authorizer: {local|openfga|authzen|opa}`;
  `decide` asks the context's hook first, for the strictest scope listing the class, an allow
  letting the rules decide and loosening nothing; the decision carries the authorizer, its
  answer and the model's version into the audit; a scope below drops no class the one above
  authorizes (`widening`).
- `agent_shield.saas.IamAuthorizer`: OpenFGA through IAM (`POST /api/iam/v1/authz/evaluate`
  with the token), the one authorizer on Datalayer and of the registered standalone Shield; a
  managed document naming an authorizer is refused.
- The gateway's `pap_*` tools classed by agentspecs' table (`PAP_TOOL_CLASSES`), a host's own
  table through `ShieldProxy(tool_class=…)` naming the company as the resource, so each PAP
  operation is decided by the Rules and the PAP grant is a decision input through the
  authorizer (`connection:<company>`); the harness's own fetch to a connected company refused
  (`ShieldProxy(companies=…)`): PAP is the only way to a company.
- `agent_shield.pap`: the company role in front of any agent on the PAP SDK's company points
  (`CompanyShield`, `ShieldedCompanyAgent`, `ShieldedOperationExecutor`, `ShieldCompanyPlugin`):
  an incoming operation classed (a term moving money is a `buy`, else a `write`; no terms, a
  `buy`) and decided by the company's policy, held for review when it says ask and released or
  refused by a person, refused in the sentence when it says deny, the answer signed
  (`Signer`), the audit in PAP's vocabulary (`operation`, `review`); the `pap` extra.
- Nothing of 0.1.x is removed; a document without `authorize:` decides as before.

## 0.1.7

The standalone side of Phase 3 (15 October 2026):

- `agent-shield serve` (`agent_shield.acp.server.ShieldServer`): the proxy as a server, one
  harness per connection, over **WebSocket** (`GET /acp` upgraded; `/acp/ws` as ACP Remote
  has it; `/message` as marimo has it; one JSON-RPC message per text frame) and **ACP
  Streamable HTTP** (`POST /acp` in — `initialize` makes the connection, `200` with the
  result and `Acp-Connection-Id`, everything else `202` —, SSE streams out, connection- and
  session-scoped by `Acp-Session-Id`, `DELETE /acp` to end; batches `501`), as the ACP
  project's RFD and the ecosystem's bridges speak them. The token in the `Authorization`
  header or, over WebSocket, in the first message (`authenticate` with `methodId` `bearer`
  and `_meta.token`), never in the address (refused `400`); beyond the loopback a token is
  required. `--harness <id>` serves the register's at `/acp/<id>`; `--bridge` relays with no
  Shield (the sidecar); an idle HTTP connection is ended. `agent-shield connect <url>`
  mirrors a served Shield on stdio. The ACP TCK through `connect` against `serve`:
  `VERDICT: CONFORMANT`; ACP Remote's `acpremote mirror` drove a shielded turn with a
  permission through it. `ShieldProxy` takes `connect_url` (the agent over the WebSocket
  channel instead of a subprocess) for the sidecar. Extras `serve` (aiohttp) and `otel`.
- `agent-shield setup --register --org --agent` (`agent_shield.registration`): the service
  agent's key read from `$AGENT_SHIELD_SERVICE_KEY`, exchanged at IAM
  (`client_credentials`) and kept with the token in `credentials.yaml` (0600, a looser mode
  not read), exchanged again before it expires; the registered `serve` pulls its policies
  from IAM (fail closed; refuses to start when IAM serves no document), exports its spans
  and counts to Datalayer's observability with the token
  (`agent_shield.tracing.configure_export`, `refresh_export_token`, `flush_export`); what a
  standalone Shield cannot have said in one sentence (`cannot_have`), PAP's availability
  (`pap_sentence`) in `setup` and `policy show`. Proved against prod1's IAM with a throwaway
  service agent, revoked after.
- `@datalayer/agent-shield`: the policy types generated from `schema/policy.schema.json`
  (`policy.generated.ts`, `npm run generate`, held equal by `npm test`); the `diff` and
  `terminal` display contracts of agent-runtimes' `portable/displays` (`readShieldDisplay`,
  `unifiedDiffLines`, `unifiedDiffText`, `terminalText`), held equal to that file by a
  test when it is beside the package; the conformance report's renderer
  (`readConformanceReport`, `renderReportMarkdown`, `renderReportHtml`) on the JSON
  `agent_shield.conformance` writes.
- The documentation: `docs/scripts/generate.py` writes the policy reference from the schema,
  the register table from agentspecs and the Python API from the docstrings;
  `docs/scripts/check_pages.py` holds every page to a **Built** and a **Not built** line and
  to commands, options, modules and links that exist; the *serve and registration*, *works
  with*, *audit* and *conformance* pages; `docs.yaml` builds the site in CI; the Makefile's
  `deploy` refuses without the distribution id.
- 17 new tests (serve, registration), 14 TypeScript tests.

## 0.1.6

0.1.3 to 0.1.5 were never published: a quote nested inside a quoted f-string in
`conformance/map.py` (a SyntaxError on Python 3.10 and 3.11, which the release's tests
caught), then the words moved out of it to a name that was not defined (a latent NameError
on a partially covered clause with no note, which no clause of the catalogue has — tested
now). 0.1.6 is the same release, compiled on 3.10, 17 tests.

The conformance side of Phase 2 (15 October 2026):

- `agent_shield.conformance`: the evidence map for AIUC-1, control by control for
  all 55 at its 2026.4 version (agentspecs 0.0.104's `standards/` catalogue),
  each with its collectors — the policy document in force and its
  versions by scope, the rules by class, the limits, the fetch and connection
  allow-lists; the record's rows by kind, behaviour and what decided them; the
  OTEL counts; the drills as a stored report; the Validate gate and the
  safety set; the benchmarks; the organization's signed documents; a third
  party's recorded reports; the facts the host asserts of its platform, each
  with where it was proved; the screens and notices — and the status rule.
  Five statuses honest by construction: *met by evidence* only when every piece
  the rule asks for was collected; *partly met* with what is missing named; *the
  organization's* until a person's document is signed, filled and in date, never
  auto-met; *a third party's* until a report recorded within the cadence says it
  passed; *not applicable* with why (the five controls retired in 2026.4). A
  policy written wider than the organization's (the application's own scope)
  drops D003 and B006 to partly met with the widening in the reason. Each
  control machine-readable: status, evidence with links and when collected,
  missing, crosswalks, the cadence clock. 14 of 14 by-hand mutants of the
  status rule killed.
- `agent_shield.report`: the conformance report per deployment and per
  organization (the weakest answer across deployments), every control with its
  status, evidence linked, the cadence clocks, the gaps, each control's
  crosswalk (the EU AI Act article, the NIST AI RMF function, the ISO/IEC 42001
  clause, the OWASP Agentic threat, and the rest the standard publishes); the
  Shield report as its Shield section (the policies in force at the
  three levels, the tests the Rules passed with the drills, the approvals and
  denials of the period with who decided, the limits reached, the coding
  agent's register entry); its first page says the Shield evidences and never
  certifies. Exported as Markdown, as a Lexical document (the Studio's), as
  JSON; for an assessor the evidence list in AIUC-1's own columns
  (*Requirement*, *Control activity*, *Evidence*, *Tags*, with the status and
  the Datalayer evidence beside), as rows and CSV, and an audit-hub JSON with
  the representative configurations attached.
- `agent_shield.conformance.continuous`: `lapses` compares two
  assessments and raises a notice per lapse — a cadence clock run out, an
  application's rules permitting more than the organization's, the
  organization's rules permitting more than before (the snapshot keeps the
  documents it decided with), a drill that failed, a document past its review,
  a control that was met and no longer is — keyed once a day each;
  `Snapshot` and `Trend` for the line over time, one point a week.
- ISO/IEC 42001 through the crosswalk: each clause answered from the
  AIUC-1 controls that cover it, the weakest of them, partly met at most where
  the crosswalk says partial, the organization's where nothing covers it; the
  same report from the same evidence.
- The `register` and `test` extras take agentspecs 0.0.104. 16 tests.

## 0.1.2

The policy side of Phase 2.

The audit side of Phase 2 (15 October 2026):

- `agent_shield.tracing`: the Shield over OTEL — every audit row, after
  its redaction, a span event on the current span (`observe`, the safe
  vocabulary only, never a sentence's text beyond the row's fields) and a
  count: `shield.actions`, `shield.decisions`, `shield.refusals`,
  `shield.limits`, by harness and deployment (`set_labels`), filed under the
  account the host exports as; `turn_span` makes one prompt a span under
  whatever is current — the face's request — so the ACP session is one trace;
  `with_traceparent` hands the W3C context to the harness in the prompt's
  `_meta.traceparent`, the key ACP reserves, a caller's own winning;
  `continued` joins a trace a caller handed in; `trace_headers` for a lent
  MCP server. OpenTelemetry stays optional: without it nothing is done, and
  never a `traceparent` nobody opened.

- The audit: a `plan` event (how many steps, their statuses; never their
  text); `fs_read` written as a row of its own (the path, the bytes) beside
  `fs_write`; `redacted_row` for whoever keeps rows elsewhere (agent-runtimes'
  record); `AuditLog.write` observes each row it writes.

- The proxy's `prompt` carries the trace in `_meta.traceparent`.

- `agent_shield.policy`: the document grows `limits.model_tokens` (the model
  budget, in tokens) and `limits.spend` (the deployment's spend limit, in
  credits, 100 a USD), each soft then hard, and a `harnesses` section — the
  harnesses a scope admits and whose credentials run them (`account`,
  `platform`, `either`). `decide_budget(context, policies, tokens=, cost=)` decides the next model request against the model limits
  alone; a hard limit's sentence says what would let the session go on (a
  cheaper model, a wider budget, a person's word). `LimitState.spent` counts
  what a model request cost.

- `agent_shield.policy.levels`: `widening(lower, above)` says, in sentences,
  every way a lower document would permit more than the one above — a rule
  that permits more than an overlapping rule above, a limit above, a fetch
  host, an MCP server or a harness the scope above does not list, a
  credentials rule not kept; `check_tightens` refuses with `PolicyWidens`
  (IAM refuses a team document with it, the runtime a session rule);
  `admits` and `credentials_rule` read the `harnesses` section strictest
  scope first. The engine's order is proved in every order the three levels
  are given.

- `agent_shield.saas`: `ManagedPolicies` pulls
  the documents of an account from IAM (`GET /mcp-policies/shield/accounts/{account_uid}`, `IamPolicySource`), keeps
  them until their `expires`, takes one pushed over a socket, and polls while
  a watcher runs (30 s); **fail closed** — with IAM unreachable and no
  unexpired copy, `PolicyUnavailable` names IAM in a sentence.

- The proxy: `replace_policies` (a changed set in force at once in every open
  session, the session's own rules kept), `refuse_all` (while
  running), `add_session_rule` / `remove_session_rule` / `rules_in_force`
  (a person tightening a running session; a rule that would permit more
  than the organization's documents refused with the sentences),
  `decide_budget`; a `policy` audit event.

- The conformance table: the same action over MCP, A2A, ACP, AG-UI
  and the embed gets the same answer at the three levels.

- `agentspecs` is an extra (`[register]`, brought by each harness extra), no
  longer a dependency: IAM installs the policy engine without the
  catalogue's sandbox stack.

- `@datalayer/agent-shield`: `Limits.model_tokens`, `Limits.spend`,
  `LIMIT_NAMES`, `LIMIT_WORDS`, `Harnesses`, `CREDENTIALS`.

## 0.1.1

The package made real (Phase 0).

- `agent_shield.policy`: the policy document (one schema, published as
  `schema/policy.schema.json`), the six action classes, three scopes
  strictest first, *first decision wins*, stateful limits with soft and hard
  thresholds, `decide(action, context, policies) -> Decision` pure and tested;
  the default policy.
- `agent_shield.register`: the harness register read from spec-shaped
  documents, with `claude-code`, `codex`, `gemini-cli`, `goose`, `opencode`
  and `openhands`, each with its terms, credential kind, pinned version and
  where it was checked; a harness without terms is not in the catalogue.
- `agent_shield.acp`: the stdio and WebSocket `ACPChannel` on the official
  SDK (protocol version 1), the normaliser of `session/update` into the
  package's neutral events (a malformed update ends the turn in a sentence),
  the workspace that answers `fs/*` and `terminal/*`, and the **proxy**:
  `agent-shield run -- <command>`, an ACP agent in front of the agent it
  launched, permissions decided by the policy, tool calls classed and
  limited, files and terminals confined to the workspace, `mcpServers`
  rewritten to the allow-list, every action in `~/.agent-shield/audit.jsonl`.
- `agent-shield setup | run | log | policy show | policy schema | policy init | harnesses | upgrade [--check] | uninstall`; `serve` says it is not built.
- `@datalayer/agent-shield`: the policy types and the decisions' sentences,
  checked against the same schema in `npm test`.
- The agent-teams scaffold's leftovers removed (the demo extra, the
  orchestration extension, the team CI step); the `datalayer.cli` and
  `datalayer.reactor.cli` entry points real and import-safe.

## 0.1.0

The name reservation: the Python distribution is **`datalayer-agent-shield`**
(PyPI refused `agent-shield` as too close to an existing project); the import
stays `agent_shield`, the npm package `@datalayer/agent-shield`, the repository
`datalayer/agent-shield`. Nothing but the version was in it.
