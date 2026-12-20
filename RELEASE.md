<!--
  ~ Copyright (c) 2023-2026 Datalayer, Inc.
  ~
  ~ BSD 3-Clause License
-->

# Making a release

One tag releases both packages, with no stored token: PyPI and npm trust
`.github/workflows/release.yaml` through OIDC (trusted publishing).

| Package                  | Registry | Version from                 | GitHub environment |
| ------------------------ | -------- | ---------------------------- | ------------------ |
| `datalayer-agent-shield`  | PyPI     | `agent_shield/__version__.py` | `pypi`             |
| `@datalayer/agent-shield` | npm      | `package.json`               | `npm`              |

Both carry **one version**, the one the tag names.

## Steps

1. Bump the version in both files (`agent_shield/__version__.py`,
   `package.json`) and write the `CHANGELOG.md` entry, on `main` or on a
   branch merged into it.

1. Tag that head of `main` and push the tag. The Release workflow runs `Py
   Tests` itself first (every supported Python, the TypeScript package, the
   ACP TCK) and builds and publishes nothing while they fail — so a red tag
   publishes nothing, and is retagged as the next number once fixed:

   ```bash
   git checkout main && git pull
   git tag vX.Y.Z
   git push origin vX.Y.Z
   gh run watch   # the Release workflow
   ```

1. The `Release` workflow checks that the tag names both versions, builds the
   wheel, the sdist and the npm tarball, publishes what is not on the
   registries yet, and creates a GitHub release with generated notes.

## Trusted publishing

- PyPI project `datalayer-agent-shield` (the import stays `agent_shield`; PyPI
  refused `agent-shield` as too close to an existing name): owner `datalayer`,
  repository `agent-shield`, workflow `release.yaml`, environment `pypi`.
  Registered on 15 October 2026. 0.1.0, the name reservation, was uploaded by
  hand before that; 0.1.1 is the first release through the workflow.
- npm package `@datalayer/agent-shield`: GitHub Actions, organization
  `datalayer`, repository `agent-shield`, workflow filename `release.yaml`,
  environment `npm`. npm's trusted publishing is configured on an existing
  package: the first version is published by hand (or the package created
  on npmjs.com), the workflow publishes the next ones. The repository is private, so npm publishes without a
  provenance statement (npm refuses one from a private repository); it
  attaches provenance by itself once the repository is public, and
  provenance then checks `package.json`'s `repository.url`, which names
  this repository.

The registry matches the repository, the workflow filename and the
environment exactly; renaming any of them means re-registering.

## The binding to Dogwood's reference

`bindings/dogwood-python` is a third package, `datalayer-agent-shield-dogwood`
on PyPI. It has its own version (`Cargo.toml`) and its own tag, `dogwood-vX.Y.Z`,
so a release of the Shield never waits for a Rust build. The workflow
`.github/workflows/dogwood-binding.yaml` checks that the tag names the version,
builds and tests the wheels, and publishes them with the sdist.

- The trusted publisher on PyPI is: project `datalayer-agent-shield-dogwood`,
  owner `datalayer`, repository `agent-shield`, workflow
  `dogwood-binding.yaml`, environment `pypi-dogwood`. 0.1.0 was uploaded by
  hand, from the wheels the workflow built; the tags publish the next ones.
- A published version never changes: any change under `bindings/` is the next
  version (`Cargo.toml` and `Cargo.lock`).
- The Shield's `dogwood` extra asks for `>=0.1.0,<0.2`: a 0.2 of the binding
  moves it in `pyproject.toml`.
- To move to another Dogwood release, change the `dogwood-*` pins in
  `Cargo.toml` with `DOGWOOD_VERSION` and `DOGWOOD_REVISION` in `src/lib.rs`,
  and `DOGWOOD_REF` in `dogwood-conformance.yaml`.
