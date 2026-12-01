# Dyadic Language Architecture

`dyadic-lang` separates authoring syntax, static verification, portable graph IR, and pluggable runtime drivers into clean compiler stages.

## Compilation and Execution Pipeline

```
  Source Files (.dy, .dyt, .dyw, .dyp, .dys)
                 |
                 v
        [ Lexer & Parser ]        Lossless spans, structural validation
                 |
                 v
     [ Type / Effect / Taint ]    Static purity (fn), capability subsets,
         & Policy Checker         Tainted<T> flow, delegation non-escalation
                 |
                 v
       [ Core IR Builder ]        dyadic.ir/1 acyclic/bounded DAGs,
        (internal/ir)             Futures, Types, content hashes, review SHA-256
                 |
                 v
       [ IR Optimizer (--opt) ]   Constant folding, algebraic identities,
        (OptimizeModule)          dead branch/node pruning, re-hashed IR
                 |
                 v
       [ Artifact Writer ]        Relocatable .dyc, dyadic.bc/1 (.dybc), Wasm 1.0
                 |
        +--------+--------+
        |                 |
        v                 v
  [ Graph / VM / Wasm ]  [ Replay / Patch Engine ]
  - Speculative reads       Compare prior IR + trace against new IR;
  - Wave scheduler          reuse preserved nodes, halt external mutations
  - Ratchet leases
  - Budget ledger
  - Wasm structs/lists/enums/match/?/contains/slice + linear heap
  - Self-hosted std.compiler executable IR emitter (types, enums, loops, match, pipelines)
  - IR-first REPL and workspace LSP (local/struct/enum hover, definition, dot-completions)
  - Black Box Ed25519 chain -> dyadic.blackbox.bundle/1 + EvidenceBundle
```

## Core Design Invariants

1. **Pure vs. Effectful Separation (`fn` vs. `fx` / `workflow`)**:
   - Functions declared with `fn` cannot invoke external capabilities, read ambient clocks/env, or access mutable stores.
   - Only `fn` calls and `speculatable` read-only `fx` (`risk read`) operations run speculatively or cache across replay.
2. **Closed Capabilities (`cap`)**:
   - No effect can execute unless declared in the enclosing signature (`with [...]`), allowed by runtime policy (`.dys`), and issued a single-use cryptographic execution lease (Ratchet model).
3. **Explicit Taint Boundaries (`Tainted<T>`)**:
   - External IO returns `Tainted<T>`. Consuming `Tainted<T>` inside `risk mutate` or `risk danger` requires explicit `verify(expr)` (structural check/sanitization) or `require approval(...)`.
4. **Fail-Closed Write-Ahead Audit**:
   - Under `audit write_ahead`, mutating operations append and hash-link their `tool.executing` / pre-effect Black Box record before host execution proceeds.
5. **Runtime Independence**:
   - The language compiler and local VM need no database server, cloud credentials, or web server. Cloud hosts (such as Dyadic API) plug in through the host driver interface and consume `.dyc` artifacts or exported POG/Matrix manifests.
