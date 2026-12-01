# Core IR Specification (`dyadic.ir/1`)

`dyadic.ir/1` is the internal intermediate representation emitted by the `dyadic` compiler into `.dyc` artifacts and consumed by the runtime scheduler, selective replay engine, and external platform bridges. Users write `.dy` / `.dyw` / `.dyt` / `.dyp` / `.dys` source, not raw IR.

## Module Structure

- `schema`: `"dyadic.ir/1"`
- `module`: module identifier string
- `artifact_kind`: `"program" | "library" | "workflow"`
- `source_sha256`: SHA-256 of normalized source inputs
- `review_sha256`: SHA-256 over canonicalized `(graphs, capabilities, roles, agents, budgets)`
- `capabilities`: normalized capability specs (`name`, `effect`, `risk`, `hosts`, `paths`, `commands`)
- `roles`: semantic model roles with primary model and ordered fallbacks
- `agents`: compiled agent templates with tool switches and capability sets
- `types`: declared struct and alias descriptors (`name`, `type_params`, `alias`, `fields`) consumed by downstream bytecode, Wasm, and inspection backends
- `enums`: declared algebraic enum variants and arities
- `functions`: pure `fn` statement/expression trees (including `field_assign`, `match` `arms[].guard`, and lowered `+`/`str`, `range`, `contains`/`has_key`)
- `graphs`: compiled `workflow` / `fx` operation DAGs (`__field_set` workflow nodes track struct field mutations cleanly inside DAG dataflow and `loop_out` exports)

## Canonical IR Optimization (`--opt`)

`ir.OptimizeModule` performs semantic-preserving IR-to-IR optimization on `dyadic.ir/1` before backend lowering (`vm`, `wasm`, `.dyc` serialization, or runtime execution):

1. Folds constant arithmetic, comparison, boolean, unary (`!!x`, `--x`), and string concatenation expressions.
2. Simplifies algebraic identities (`x + 0`, `x * 1`, `x * 0`, `true && x`, `x && true`, `false || x`, `x || false`).
3. Prunes constant `if true`/`if false` branches (flattening single- and multi-statement blocks), `while false` loops, unreachable post-return statements, false `match` guards, and constant-literal `match` expressions.
4. Trims unreachable pure DAG nodes (`const`, `pure_call`) while preserving effectful nodes and synchronized `ContentHash` / `ReviewSHA256` digests.

## Operation DAG Nodes (`IRNode`)

Every node in an `IRGraph` records:

- `id`: stable identifier (`n1`, `n2`, or binding slug)
- `content_hash`: SHA-256 over canonical `(op, args, capability, depends_on_hashes, when, loop_init, loop_out, body, retry, timeout_ms)`
- `op`: one of `const`, `pure_call`, `effect_call`, `speculate_read`, `agent_run`, `verify_taint`, `approval_gate`, `branch`, `loop`, `return`
- `symbol`: target function, host builtin, or agent identifier
- `capability`: capability name exercised (empty for pure ops)
- `risk`: `read | safe | mutate | danger`
- `speculatable`: true strictly for clean `risk == read` non-tainted nodes
- `tainted_output`: true if node introduces untrusted data (`Tainted<T>`)
- `inputs`: typed expressions or `$future` edge references (`FutureRef{node, field, index}`)
- `loop_init` / `loop_out` / `body`: canonical structured loop inputs, exported mutated variable names, and statement body for `op == "loop"`, projected into downstream `$future` edges
- `depends_on`: explicit control/data dependencies (validated acyclic via topological sort)
- `when`: optional guard expression evaluated against upstream resolved outputs
- `retry`: bounded retry spec (`limit` 0..5, `backoff_ms`)
- `timeout_ms`: optional positive millisecond bound
- `span`: exact source location (`file`, `line`, `col`)

## Content-Addressed Replay Semantics

Given prior `(prevIR, trace)` and updated `nextIR`:

1. Match nodes cleanly by `id` / structural identity and walk topological order.
2. Compute transitive dependency validity (`depsValid`).
3. If `depsValid` and `prevNode.content_hash == nextNode.content_hash` and `traceNode.status in {"completed", "reused", "idempotent_reused"}`: classify **`preserved`** and reuse recorded output without side-effect replay.
4. Else if `nextNode.risk in {"mutate", "danger"}` and (`traceNode.dispatched == true` or `nextNode.content_hash != prevNode.content_hash`): classify **`blocked_effect`**, requiring explicit operator approval rather than automatic re-execution.
5. Else if `depsValid == false` and `prevNode.content_hash == nextNode.content_hash`: classify **`recheck`**.
6. Otherwise classify **`redo`**.
