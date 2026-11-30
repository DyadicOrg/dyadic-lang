# File Extensions and Project Structure

This specification defines every source, configuration, manifest, and compiled file convention recognized by the `dyadic` toolchain.

## Canonical Table

| Extension / File | Purpose | Parser / Checker Rules |
|---|---|---|
| `.dy` | Primary source code | Full Dyadic language: modules, types, enums, capabilities, `fn`, `fx`, `workflow`, `agent`, `role`, `budget`. |
| `.dyt` | Type and interface declarations | Exports `type`, `enum`, `cap`, `role`, and `fn`/`fx` signatures without implementation bodies. |
| `.dyw` | Standalone workflow definitions | Accepts imports, local contracts, and `workflow` blocks; disallows module-level arbitrary server config. |
| `.dyp` | Reusable package / capability definition | Requires `package <name>` and `version "..."`; bundles reusable typed exports and required capabilities. |
| `.dys` | Runtime and system configuration | Accepts `system <name>`, `mode`, `audit`, `budget`, `role`, and `allow` / `ask` / `deny` capability policy rules. |
| `.dyc` | Compiled artifact | Portable `dyadic.ir/1` + review SHA-256 + source map + artifact kind (`program`, `library`, `workflow`). |
| `.dyl` | Reserved (not generated at v1) | Rejected by compiler/build tools at v1 with ADR-0002 diagnostic pointing to `.dyc`; reserved for future native OS library linking. |
| `dyadic.toml` | Project manifest | Declares package metadata, edition, entrypoint, targets, dependencies, and compiler limits. |
| `dyadic.lock` | Dependency lockfile | Pins exact dependency revisions, content SHA-256 digests, and license/capability attestations. |

## Project Layout

```text
my-project/
  dyadic.toml
  dyadic.lock
  src/
    main.dy
    types.dyt
    pipelines.dyw
  config/
    runtime.dys
  build/
    my-project.dyc
```

## Interoperability Rule

A single `main.dy` file compiles and runs without creating `.dyt`, `.dyw`, `.dyp`, or `.dys` files. Specialized extensions restrict what declarations are permitted in that file so tools, editors, reviewers, and UI workflows can verify smaller trust boundaries mechanically.
