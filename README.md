# dyadic-lang

`dyadic-lang` is a capability-typed programming language, compiler, core IR (`dyadic.ir/1`), runtime, Black Box evidence verifier, and Language Server built around Dyadic execution graphs and verifiable agent workflows.

Pure functions (`fn`), effectful functions (`fx`), and durable operation graphs (`workflow`) compile into content-addressed DAGs with explicit capability grants, taint tracking (`Tainted<T>`), model roles, resource budgets, and Ed25519 hash-chained execution traces (`dyadic.blackbox.bundle/1`).

## Design Principles

1. **Capabilities and Finite Leases**: External effects require explicit `cap` declarations with risk tiers (`read < safe < mutate < danger`). The runtime issues single-use leases bound to run, node, and canonical argument digest under system rules (`allow`, `ask`, `deny`).
2. **Typed Taint Tracking**: Untrusted network inputs return `Tainted<T>` and cannot cross into agents or mutating sinks without `verify(...)`.
3. **Bounded Speculation**: Only `speculatable fx` declarations restricted to clean `read` capabilities may prefetch concurrently before downstream steps resolve.
4. **Content-Addressed Selective Replay**: Every node hashes its normalized operation, inputs, modifiers, and upstream dependency hashes. `dyadic replay` reuses `preserved` outputs while blocking blind re-execution of `mutate` / `danger` effects.
5. **Write-Ahead Black Box Evidence**: Mutating nodes log pre-execution events in `enforce` mode, seal RFC 8785 canonical JSON events in a SHA-256 chain with salted content commitments, and sign checkpoints with Ed25519 (`dyadic.blackbox.bundle/1`).

## File Extensions

- `.dy`: Primary Dyadic source modules
- `.dyt`: Interfaces, types, enums, capability contracts, roles, and signature-only declarations
- `.dyw`: Standalone durable workflows
- `.dyp`: Package and reusable capability bundle definitions (`package`, `version`, `requires`)
- `.dys`: System runtime policy, audit, budget defaults, and `allow` / `ask` / `deny` rules
- `.dyc`: Compiled `dyadic.ir/1` artifact container (`program`, `library`, or `workflow`)
- `.dyl`: Reserved for future native OS library linking (explicitly rejected at compile time with guidance pointing to `.dyc`)
- `dyadic.toml` / `dyadic.lock`: Project manifest and capability-audited lockfile

See [docs/file-extensions.md](docs/file-extensions.md) and [docs/adr/0002-file-extensions-and-dyl-reservation.md](docs/adr/0002-file-extensions-and-dyl-reservation.md) for details.

## Quick Start

Build the CLI (`Go 1.26+`, zero external module dependencies):

```sh
go test ./...
go build -o dyadic ./cmd/dyadic
```

Compile and run the `hello` example:

```sh
dyadic check examples/hello
dyadic build examples/hello -o hello.dyc
dyadic run hello.dyc --bundle hello.bundle.json
dyadic verify hello.bundle.json
```

Compile and run the multi-extension `research-agent` example (`.dyt` + `.dys` + `.dyp` + `.dyw`):

```sh
dyadic check examples/research-agent
dyadic build examples/research-agent -o research.dyc
dyadic run research.dyc --approve --sandbox ./tmp-sandbox --param url=https://dyadic.app/docs --bundle research.bundle.json
dyadic verify research.bundle.json
```

Export a workflow graph as a Dyadic Server `/v1/pog` plan or inspect pure Matrix (`.dm`) subset compatibility:

```sh
dyadic export-pog examples/research-agent --param url=https://dyadic.app/docs
dyadic matrix-check examples/hello
```

## CLI Commands

- `dyadic check <path>`: Parse and run static type, purity, capability, speculation, and taint checks
- `dyadic build <path>`: Compile workspace or source to `.dyc` (`dyadic.ir/1`)
- `dyadic run <path-or-.dyc>`: Execute a graph or pure function with sandbox, budget, leases, memory, and optional Black Box bundle / replay trace output
- `dyadic inspect <path-or-.dyc>`: Print module metadata, capabilities, DAG nodes, dependencies, and content hashes
- `dyadic verify <bundle.json>`: Verify event chain continuity, RFC 8785 canonical encoding, salted commitments, and Ed25519 checkpoints
- `dyadic replay --prev <a.dyc> --trace <trace.json> --next <b.dyc>`: Classify nodes (`preserved`, `recheck`, `redo`, `blocked_effect`) and safely replay
- `dyadic export-pog <path-or-.dyc>`: Export DAG to `/v1/pog` plan JSON
- `dyadic matrix-check <path-or-.dyc>`: Report compatibility with pure deterministic Matrix (`.dm`)
- `dyadic lsp`: Run stdio JSON-RPC Language Server (`publishDiagnostics`, `documentSymbol`, `hover`)
- `dyadic fmt <path>`: Normalize formatting across Dyadic source files
- `dyadic init <dir>`: Scaffold `dyadic.toml`, `dyadic.lock`, and `src/main.dy`

## Repository Layout

- `cmd/dyadic/`: CLI binary entrypoint and integration tests
- `internal/project/`: Extension taxonomy, `dyadic.toml` / `dyadic.lock`, deterministic discovery
- `internal/lexer/`, `internal/ast/`, `internal/parser/`: Source scanner, AST, recursive-descent parser
- `internal/types/`: Static type, purity, capability attenuation, speculation, and taint checker
- `internal/ir/`: `dyadic.ir/1` DAG compiler, topological sort, content hashes, `.dyc` codec
- `internal/blackbox/`: RFC 8785 canonical JSON, salted commitments, Ed25519 checkpoint signer and verifier
- `internal/runtime/`: Concurrent wave scheduler, Ratchet single-use leases, budget tracker, scoped memory, sandboxed adapters
- `internal/replay/`: Selective replay planner and guarded re-executor
- `internal/interop/`: `/v1/pog` plan exporter and pure Matrix compatibility analyzer
- `internal/lsp/`: Language Server Protocol server over stdio
- `std/`: Core language contract definitions ([std/core.dyt](std/core.dyt))
- `schemas/`: JSON Schemas for `dyadic.ir/1` and `dyadic.evidence/1`
- `editor/syntaxes/`: TextMate grammar for `.dy`, `.dyt`, `.dyw`, `.dyp`, `.dys`
- `docs/`: Architecture, language specification, IR specification, ecosystem audit, and ADRs
- `examples/`: Runnable `hello` and `research-agent` workspaces
