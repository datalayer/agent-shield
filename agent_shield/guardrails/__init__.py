# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The checks a host runs beside the decision: text in, verdict out.

Pure functions and small classes on the standard library, with no agent
framework: a host calls them from its own hooks.

- :mod:`.credentials` — what is a secret, the secrets the process holds, and
  the one redaction of everything written or shown;
- :mod:`.content` — a prompt that tries to take the agent over, personal
  data, a credential shown, blocked keywords, a data scope, instructions in
  what a tool gave back;
- :mod:`.budget` — a session's model budget: what its model requests
  spent, and whether the next one may go on;
- :mod:`.harness` — the skills and guards rules of an organization, its
  teams and a person as the documents a native agent's harness is held to,
  and a withheld skill's folder set aside.

Nothing is imported here: a module is loaded when it is named.
"""
