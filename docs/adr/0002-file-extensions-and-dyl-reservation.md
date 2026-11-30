# ADR-0002: Language File Extensions and `.dyl` Disposition

Status: Accepted

## Context

The language specification defines several specialized filenames alongside `.dy` and asks explicitly whether `.dyl` is necessary alongside `.dyc`.

## Decision

Dyadic recognizes a small, non-redundant file taxonomy with clear roles:

| Path / Suffix | Role | Rules |
|---|---|---|
| `.dy` | Primary source module | Supports the complete language: types, capabilities, functions, workflows, agents, memory, policies, and entrypoints. Single-file programs need nothing else. |
| `.dyt` | Type and interface declarations | Exports types, structs, enums, capabilities, model roles, and function/effect signatures without executable bodies. Useful for SDK contracts, host FFI specs, and stdlib stubs. |
| `.dyw` | Standalone workflow definition | Restricted to typed workflow graphs, futures, retries, approvals, and read-only expressions. Designed for portable automations and UI-imported templates. |
| `.dyp` | Reusable package/capability bundle | Declares versioned skills, tool adapters, and packaged exports replacing fragmented `skill.json`, `agent.json`, and `plugin.json` descriptors. |
| `.dys` | System and runtime configuration | Declares audit modes, budget ceilings, model role routing, and default capability allow/ask/deny policies. |
| `.dyc` | Compiled IR and artifact bundle | Canonical RFC 8785 / JSON container holding `dyadic.ir/1`, resolved type/capability manifest, content-addressed `review_sha256`, source map, and artifact kind (`program`, `library`, or `workflow`). |
| `.dyl` | Reserved (not emitted at v1) | Reserved explicitly for a future native AOT-linked shared OS library archive. |
| `dyadic.toml` | Project manifest | Package identity, entrypoints, dependencies, and compiler/runtime settings. |
| `dyadic.lock` | Reproducible lockfile | Pinned git/content hashes, transitive capability digests, and verification status. |

## Rationale Against Dual `.dyl` and `.dyc` Now

`.dyc` already embeds `artifact.kind` (`program | library | workflow`) over the same relocatable, content-addressed `dyadic.ir/1` graph. Creating `.dyl` for IR libraries today would duplicate encoding, verification, and caching code with zero technical distinction. The extension `.dyl` stays registered in project discovery and rejected with an actionable diagnostic referencing ADR-0002 until native OS binary/ABI linking requires a distinct container.
