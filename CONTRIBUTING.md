# Contributing to Dyadic

Thank you for contributing to `dyadic-lang`. Every contribution helps keep Dyadic's canonical intermediate representation (`dyadic.ir/1`), static guarantees, and multi-target backends coherent and dependable.

## Prerequisites

- **Go 1.26** (zero external Go module dependencies; standard library only)
- **Node.js 24+** (optional, required for live WebAssembly 1.0 execution tests)
- **Git**

## Architectural Principles

1. **Canonical IR as Single Source of Truth (`internal/ir`)**: Type checking, optimization (`--opt`), VM bytecode compilation (`internal/vm`), WebAssembly compilation (`internal/wasm`), workflow execution (`internal/runtime`), selective replay (`internal/replay`), and interop (`internal/interop`) must operate on canonical `dyadic.ir/1` rather than bypassing IR with AST shortcuts.
2. **Parity Across Backends**: Language features (structs, enums, maps, ranges, closures, loops, `match`, `?`, generics, stdlib builtins) should behave consistently across the AST/IR evaluator, bytecode VM, and Wasm 1.0 compiler whenever applicable.
3. **Deterministic, Fail-Closed Verification**: Changes affecting Black Box evidence (`internal/blackbox`), capability checks, taint propagation, or optimizer rewrites must preserve canonical digests (`ContentHash`, `ReviewSHA256`, RFC 8785 chains).
4. **Formatter Cleanliness**: All Go files must be formatted with `gofmt` and all Dyadic source files (`std/`, `examples/`) must pass `dyadic fmt --check`.

## Local Development Workflow

```bash
# 1. Verify Go formatting and static checks
gofmt -l .
go vet ./...

# 2. Run the full Go test suite
# (Add -race on Linux/macOS or environments with CGO enabled)
go test -count=1 -v ./...

# 3. Build the CLI and test standard library + examples
go build -o dyadic ./cmd/dyadic
./dyadic test std
./dyadic test examples/hello
./dyadic test examples/research-agent
./dyadic test examples/wasm-math
./dyadic fmt --check examples std
```

## Making Changes

1. Open an issue or discuss major architectural changes referencing the relevant specification or ADR under [`docs/`](docs/README.md).
2. Keep pull requests focused and include unit and end-to-end tests covering both positive behavior and compile-time/runtime rejection cases.
3. Run the full verification suite above before opening a pull request.
4. Ensure CI passes on Ubuntu with `-race` and Node 24 Wasm validation.

## Licensing

By contributing to `dyadic-lang`, you agree that your contributions will be licensed under the [Apache License, Version 2.0](LICENSE).
