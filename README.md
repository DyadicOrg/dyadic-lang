# dyadic-lang

`dyadic-lang` is a capability-typed programming language, compiler, stack bytecode VM (`dyadic.bc/1`), WebAssembly binary backend (`.wasm`), core DAG IR (`dyadic.ir/1`), Black Box evidence verifier, and Language Server built around verifiable execution graphs and agent workflows.

Pure functions (`fn`), effectful functions (`fx`), and durable operation graphs (`workflow`) compile into content-addressed DAGs with explicit capability grants, command-prefixed `shell.exec` allowlists, taint tracking (`Tainted<T>`), generic types/enums/functions (`Option<T>`, `Result<T, E>`), first-class `fn(A) -> R` function values, `?` error propagation, `while` / `break` / `continue` and bounded `for` loops, compound assignment (`+=`, `-=`, `*=`, `/=`) and map/list index mutation (`m[k] = v`), module-qualified imports, algebraic enums with exhaustive `match`, lambdas and collection pipelines (`|>`), atomic workspace patching (`workspace.patch`), durable idempotency ledgers, model roles with fallback routing, resource budgets, embedded `test` blocks, an interactive REPL, and Ed25519 hash-chained execution traces (`dyadic.blackbox.bundle/1`).

## Design Principles

1. **Capabilities and Finite Leases**: External effects require explicit `cap` declarations with risk tiers (`read < safe < mutate < danger`). The runtime issues single-use leases bound to run, node, and canonical argument digest under system rules (`allow`, `ask`, `deny`).
2. **Typed Taint Tracking**: Untrusted network inputs return `Tainted<T>` and cannot cross into agents or mutating sinks without `verify(...)`.
3. **Bounded Speculation**: Only `speculatable fx` declarations restricted to clean `read` capabilities may prefetch concurrently before downstream steps resolve.
4. **Module Isolation and `pub` Visibility**: Cross-module references enforce `import` resolution and explicit `pub` visibility, verified alongside `dyadic.lock` source hashes (`--locked`).
5. **Content-Addressed Selective Replay**: Every node hashes its normalized operation, inputs, modifiers, and upstream dependency hashes. `dyadic replay` reuses `preserved` outputs while blocking blind re-execution of `mutate` / `danger` effects.
6. **Write-Ahead Black Box Evidence**: Mutating nodes log pre-execution events in `enforce` mode, seal RFC 8785 canonical JSON events in a SHA-256 chain with salted content commitments, and sign checkpoints with Ed25519 (`dyadic.blackbox.bundle/1`).

## Bootstrap Compiler Host

`dyadic` is currently implemented as a bootstrap toolchain in dependency-free Go (`Go 1.26+` stdlib only) while standard library modules and the self-hosted tokenizer and IR compiler frontend (`std/core.dyt`, `std/text.dy`, `std/collections.dy`, `std/verify.dy`, `std/math.dy`, `std/selfhost.dy`, `std/compiler.dy`) are written directly in Dyadic. Programs compile down to:

- `dyadic.ir/1` (`.dyc`) portable DAG artifacts
- `dyadic.bc/1` (`.dybc`) deterministic stack VM bytecode (`dyadic disasm`, `dyadic run --vm` / `dyadic run foo.dybc`)
- Binary WebAssembly 1.0 (`.wasm`) modules with `Int`, `Float` (`f64`), `Bool`, `while`/`for`/`break`/`continue` control flow, and linear-memory UTF-8 `Str` bump allocation (`dyadic build --target wasm`)

## File Extensions

- `.dy`: Primary Dyadic source modules
- `.dyt`: Interfaces, types, enums, capability contracts, roles, and signature-only declarations
- `.dyw`: Standalone durable workflows
- `.dyp`: Package and reusable capability bundle definitions (`package`, `version`, `requires`)
- `.dys`: System runtime policy (`mode enforce | permissive | observe`), audit, budget defaults, and `allow` / `ask` / `deny` rules
- `.dyc`: Compiled `dyadic.ir/1` artifact container (`program`, `library`, or `workflow`)
- `.dyl`: Reserved for future native OS library linking (explicitly rejected at compile time with guidance pointing to `.dyc`)
- `dyadic.toml` / `dyadic.lock`: Project manifest and capability-audited lockfile

See [docs/file-extensions.md](docs/file-extensions.md) and [docs/adr/0002-file-extensions-and-dyl-reservation.md](docs/adr/0002-file-extensions-and-dyl-reservation.md) for details.

## Quick Start

Build and test the toolchain (`Go 1.26+`, zero external module dependencies):

```sh
go test -race ./...
go build -o dyadic ./cmd/dyadic
```

Run built-in language tests across the standard library and examples:

```sh
dyadic test std
dyadic test examples/hello
dyadic test examples/research-agent
dyadic test examples/wasm-math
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

Compile pure Dyadic functions directly to WebAssembly or inspect VM bytecode:

```sh
dyadic build examples/wasm-math -o math.wasm
dyadic build examples/wasm-math --target vm -o math.dybc
dyadic disasm examples/wasm-math
```

Export a workflow graph as a Dyadic Server `/v1/pog` plan or check pure Matrix (`.dm`) compatibility:

```sh
dyadic export-pog examples/research-agent --param url=https://dyadic.app/docs
dyadic matrix-check examples/hello
```

## CLI Commands

- `dyadic check <path>`: Parse and run static type, purity, module visibility, capability, speculation, and taint checks (`--locked`, `--json`)
- `dyadic build <path>`: Compile workspace or source to `--target ir` (`.dyc`), `--target vm` (`.dybc`), or `--target wasm` (`.wasm`), optionally passing `--opt` for canonical IR optimization
- `dyadic run <path-or-artifact>`: Execute a workflow, pure function, `.dyc` IR, or `.dybc` bytecode with sandbox, budget, leases, memory, durable idempotency ledger (`--ledger`, `--idempotency-key`), `--opt`, `--vm`, `--shell`, fallback routing, and Black Box bundle / trace export
- `dyadic test <path>`: Discover and execute all `test "..." { ... }` blocks across stdlib, workspaces, and workflows
- `dyadic disasm <path-or-.dyc>`: Print stack bytecode instructions (`dyadic.bc/1`) for compiled pure functions and closures (supports `--opt`)
- `dyadic inspect <path-or-artifact>`: Print IR/bytecode metadata, capabilities, DAG nodes, dependencies, content hashes, `--opt` IR output, and optional `--schema` validation
- `dyadic verify <file.json>`: Cryptographically verify a Black Box bundle or validate `--schema` `dyadic.ir/1` / `dyadic.evidence/1` files
- `dyadic replay --prev <a.dyc> --trace <trace.json> --next <b.dyc>`: Classify nodes (`preserved`, `recheck`, `redo`, `blocked_effect`) and safely replay
- `dyadic export-pog <path-or-.dyc>`: Export DAG to `/v1/pog` plan JSON (or POST live with `--submit <url> --token <bearer>`)
- `dyadic matrix-check <path-or-.dyc>`: Report compatibility with pure deterministic Matrix (`.dm`)
- `dyadic matrix-export <path-or-.dyc>`: Export pure Matrix-compatible functions as `.dm` source (`-o` or stdout)
- `dyadic lsp`: Run workspace-aware stdio JSON-RPC Language Server (`publishDiagnostics`, `documentSymbol`, `definition`, `completion`, `hover`, including dotted `mod.fn`, struct/enum/local navigation, and dot-completions)
- `dyadic repl`: IR-first interactive session with `:type`, `:ir`, `:bc`, `:reset`, and `std.*` imports
- `dyadic fmt <path>`: Comment-preserving canonical formatter (`--check`)
- `dyadic init <dir>`: Scaffold `dyadic.toml`, `dyadic.lock`, and `src/main.dy`

## Repository Layout

- `cmd/dyadic/`: CLI binary entrypoint and integration tests
- `internal/project/`: Extension taxonomy, `dyadic.toml` / `dyadic.lock`, deterministic discovery
- `internal/lexer/`, `internal/ast/`, `internal/parser/`: Comment-preserving scanner, typed AST, recursive-descent parser (including string interpolation, ranges, `in`, struct field assignment, and `when` guards)
- `internal/types/`: Static type, purity, module/visibility, exhaustive `match` (with guards), capability attenuation, speculation, and taint checker (including `Tainted<Str>` interpolation flow)
- `internal/ir/`: `dyadic.ir/1` DAG compiler, `OptimizeModule` IR optimizer (`--opt`), topological sort, content hashes, `.dyc` codec
- `internal/vm/`: `dyadic.bc/1` bytecode compiler, step-bounded stack VM, and disassembler
- `internal/wasm/`: Direct binary WebAssembly 1.0 (`.wasm`) compiler backend (`Int`, `Float`, bounded loops, linear memory `Str`, structs, lists, enums, `match`, `?`, `contains`, `slice`, `starts_with`, `ends_with`, `sum`, `min`, `max`, `reverse`, short-circuit boolean logic)
- `internal/blackbox/`: RFC 8785 canonical JSON, salted commitments, Ed25519 checkpoint signer and verifier
- `internal/runtime/`: Concurrent wave scheduler, Ratchet single-use leases, budget tracker, scoped memory, durable idempotency ledger, atomic `workspace.patch`, fallback/free-only routing, sandboxed host adapters, and `test` runner
- `internal/replay/`: Selective replay planner and guarded re-executor
- `internal/interop/`: `/v1/pog` plan exporter/HTTP submitter and pure Matrix compatibility analyzer
- `internal/format/`: Canonical comment-preserving source formatter
- `internal/lsp/`: Workspace-aware Language Server Protocol server over stdio
- `std/`: Standard library embedded via `std.BuiltinModules` ([core.dyt](std/core.dyt), [text.dy](std/text.dy), [collections.dy](std/collections.dy), [verify.dy](std/verify.dy), [math.dy](std/math.dy), [selfhost.dy](std/selfhost.dy), executable IR compiler [compiler.dy](std/compiler.dy))
- `schemas/`: JSON Schemas for `dyadic.ir/1` and `dyadic.evidence/1`
- `editor/syntaxes/`: TextMate grammar for `.dy`, `.dyt`, `.dyw`, `.dyp`, `.dys`
- `docs/`: Architecture, language specification, IR specification, ecosystem audit, and ADRs
- `examples/`: Runnable `hello`, `research-agent`, and `wasm-math` workspaces
