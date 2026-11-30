# ADR-0003: Unifying Matrix, POG, Speculation, and Selective Replay

Status: Accepted

## Context

In the prior Dyadic codebase:
- Matrix (`dm_engine/durable.py`) handles durable cursors, content-addressed `review_subject` hashes, retries, and schedules.
- POG (`core/dyadic_core/pog/`) handles topological wave scheduling, `$future` bindings, `when` conditions, safe read speculation (`SpeculationEngine`), and conflict detection (`EvidenceBuilder`).
- Workspace Patches (`core/dyadic_core/workspace/patches.py`) classifies plan steps into `preserved`, `recheck`, `redo`, and external side-effect holds.

Because these systems do not share one IR, selective patching has to infer text/tool correlations heuristically over conversation logs.

## Decision

1. **Single Execution Graph Model**: Control flow and dataflow inside a `workflow` lower to an explicit DAG of typed `IRNode` records connected by `FutureEdge`s (`Data` and `Control`).
2. **Speculation Boundary by Construction**: Only nodes referencing `fn` (pure) or `fx` marked `speculatable` with capability `risk == read` and clean (non-tainted) inputs can be scheduled speculatively by the scheduler. Speculation runs on an isolated read-only context.
3. **Content-Addressed Selective Replay**:
   - Every IR node carries `content_hash = sha256(op, canonical_args, capability_digest, upstream_content_hashes)`.
   - Given a prior `IRModule` + executed `Trace` and a revised `IRModule`, `replay.Plan` walks topological order and assigns each node one of:
     - `preserved`: `content_hash` and all dependency `content_hash` values match a succeeded recorded node; cached output is reused without re-execution.
     - `recheck`: clean node structure unchanged, but a dependency changed or outcome was partial.
     - `redo`: pure computation or `read` node whose `content_hash` changed.
     - `blocked_effect`: a `mutate` or `danger` node whose prior effect reached external state or whose hash changed; held for explicit operator confirmation rather than blindly replayed.

## Consequences

- Eliminates duplicated graph execution logic and removes heuristic dependency guessing during selective repair.
- Preserves Matrix's core invariant: an uncertain recorded dispatch is never reissued silently.
