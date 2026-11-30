# ADR-0001: Core IR, Type/Effect Lattice, and Taint Separation

Status: Accepted

## Context

In the existing Dyadic application, execution semantics are split across four distinct implementations:

1. `dm_engine` (`.dm` block parser, pure `values` expression IR, durable cursor)
2. `dyadic_core.pog` (explicit/intent-compiled DAGs, `$future` edges, speculative read-only execution)
3. `dyadic_core.tools.execute` (sandboxed QuickJS programmatic tool loops)
4. `dyadic_core.ai` / `agents` (conversational loops and single-level delegation)

Policy enforcement (`permission_profiles.py`), finite dispatch authority (`ratchet.py`), taint tracking (`provenance.py`), and usage holds (`usage/ledger.py`) exist as dynamic runtime checks layered onto Python calls rather than compile-time guarantees.

## Decision

1. **Unified Core IR (`dyadic.ir/1`)**: Every `.dy`, `.dyt`, `.dyw`, `.dyp`, and `.dys` compilation unit lowers through typechecking into a strongly typed, acyclic + bounded-loop operation graph IR (`dyadic.ir/1`). Compiler internals remain internal; users author human-facing Dyadic code.
2. **Pure Functions vs. Effectful Computations (`fn` vs. `fx`)**:
   - `fn` declarations have an empty effect row, finite value semantics, and zero ambient state. Only `fn` expressions are eligible for constant folding and zero-side-effect speculative caching.
   - `fx` and `workflow` declarations declare explicit capability sets (`with [...]`) and resource bounds (`within ...`).
3. **Static Capability & Taint Lattice**:
   - Capabilities carry a `risk` (`read | safe | mutate | danger`) and domain scopes (`hosts`, `paths`, `models`, `memory`).
   - External/untrusted reads return `Tainted<T>`. Passing a tainted value into a `mutate` or `danger` capability is a static type error unless mediated by an explicit `verify(...)` boundary or reviewed `require approval` gate.
4. **Non-Escalating Delegation**:
   - An `agent` block may only claim capabilities that are a strict subset of its enclosing `fx` or `workflow` grant (`caller_caps`). Attempting to grant wider authority inside delegation fails compilation and runtime admission.

## Consequences

- Speculation, async futures, durable replay, and capability attenuation operate on one shared IR instead of four incompatible executors.
- Existing HTTP/PostgreSQL runtime adapters become drivers behind clean IR port traits rather than owning language semantics.
