# Copyright (c) 2025-2026 Datalayer, Inc.
#
# BSD 3-Clause License

"""The checks a host runs beside the decision: text in, verdict out.

Pure functions and small classes on the standard library, with no agent
framework: a host calls them from its own hooks.

- :mod:`.credentials` — what is a secret, the secrets the process holds, and
  the one redaction of everything written or shown.

Nothing is imported here: a module is loaded when it is named.
"""
