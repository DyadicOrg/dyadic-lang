# Dyadic Language Specification (v0.1)

This document defines the v0.1 syntax and static semantics of Dyadic.

## Lexical Structure

- Encoding: valid UTF-8, NUL bytes rejected.
- Comments: `// line comment` and `# hash comment` (preserved metadata; ignored by execution).
- Identifiers: `[A-Za-z_][A-Za-z0-9_]*` (hyphenated identifiers permitted inside system/config keys when quoted or namespaced).
- Literals:
  - Integers (`Int`, signed safe 53-bit exact JSON range or full int64 internally with explicit canonical checks)
  - Floats (`Float`, finite IEEE 754 only; `NaN` and `Inf` rejected as non-canonical data)
  - Strings (`Str`, UTF-8 double-quoted with standard escapes)
  - Booleans (`Bool`: `true`, `false`)
  - Duration literals (`500ms`, `2s`, `15m`, `1h`)
  - Currency cost literals (`0.25 USD`)
  - Lists (`[...]`) and Struct/Record literals (`TypeName { field: expr }`, `{ key: expr }`)

## Top-Level Declarations

### Module & Imports

```dy
module app.billing
import research.contracts
```

### Types & Algebraic Structures

```dy
pub type SearchHit = {
  title: Str,
  url: Str,
}

pub enum Outcome {
  Ok(Str),
  Retryable(Str),
  Fatal(Str),
}
```

### Capabilities (`cap`)

```dy
pub cap WebRead {
  effect net.read
  hosts ["dyadic.app", "docs.python.org"]
  risk read
}
```

Valid `risk` levels in strict ordering: `read < safe < mutate < danger`.

### Model Roles (`role`) & Agents (`agent`)

```dy
pub role research {
  model: "dyadic/reason-v1"
  fallback: ["dyadic/fast-v1"]
  free_only: false
}

pub agent Analyst using role.research with [WebRead] {
  instructions: "Inspect sources carefully and preserve conflicting facts."
}
```

An `agent` can appear at module scope or inside a `workflow`. Its declared capability set must be a subset of the caller's active grant at invocation time.

### Pure Functions (`fn`)

```dy
fn summarize_title(title: Str, max_len: Int) -> Str {
  if len(title) > max_len {
    title
  } else {
    "Item: " + title
  }
}
```

`fn` bodies are checked for purity: calling an `fx`, performing IO, or declaring `require approval` inside `fn` is a compile error.

### Effectful Functions (`fx`) & Speculation

```dy
pub speculatable fx web_fetch(url: Str) -> Tainted<Str> with [WebRead] {
  net.fetch(url)
}
```

Only `fx` declarations whose capabilities have `risk == read` and return non-mutating results may carry the `speculatable` modifier.

### Workflows & Durable Execution Graphs (`workflow`)

```dy
workflow audit_release(url: Str) -> Report
  with [WebRead, WorkspaceWrite]
  within { calls: 12, nodes: 32, concurrency: 4, cost: 0.50 USD, wall: 60s }
{
  let page = web_fetch(url) retry 2 backoff 2s timeout 15s
  let clean = verify(page) when len(page) > 0
  let analysis = agent.run(Analyst, clean)

  require approval("Persist audit artifact") for WorkspaceWrite
  fs.write("reports/audit.txt", analysis)

  Report { url: url, summary: analysis }
}
```

Statements inside a `workflow` automatically induce typed DAG nodes in `dyadic.ir/1`. Data references between bindings (`page` -> `clean` -> `analysis`) emit typed future dependencies without manual JSON edge syntax.

### Standalone System Configuration (`.dys`) and Packages (`.dyp`)

`.dys` files declare runtime defaults:

```dy
system app.runtime

mode enforce
audit write_ahead

budget default {
  calls: 16
  nodes: 64
  concurrency: 8
  cost: 0.25 USD
  wall: 30s
}

allow WebRead
ask WorkspaceWrite
deny DangerShell
```

`.dyp` files package reusable capabilities, skills, and exports:

```dy
package research.search

version "0.1.0"
requires [WebRead]

pub speculatable fx search(q: Str) -> Tainted<List<SearchHit>> with [WebRead] {
  net.search(q)
}
```

### Closures, Maps, Control Flow, Error Propagation, Pattern Matching, and Embedded Tests

Pure functions, effectful functions, and workflows also support:

- **String Interpolation & Taint Flow**: Double-quoted `"prefix ${expr}"` strings lower into canonical IR string concatenation (`+` and `str(...)`), preserve `\${...}` escapes as literal text, and propagate `Tainted<Str>` whenever any interpolated part is tainted.
- **Ranges & Membership (`..`, `..=`, `in`)**: Integer range expressions (`start..end` exclusive, `start..=end` inclusive) produce `List<Int>`, while `x in collection` checks element membership on `List<T>`, key membership on `Map<Str, V>`, and substring containment on `Str` (evaluating to `Bool`).
- **Maps, Struct Field Assignment & Mutation**: `Map<K, V>` literals (`{:}` for empty, `{ "k": v }` for entries), indexing `m["k"]`, index assignment `m["k"] = v` / `xs[i] = v`, struct field assignment `rec.field = v` (plus compound `+=`, `-=`, `*=`, `/=`), and pure helpers (`keys`, `values`, `has_key`, `merge`). In workflows, mutating a binding's field emits canonical `__field_set` DAG transitions and tracks loop state.
- **Lambdas, First-Class Function Types & Pipelines**: `fn(A, B) -> R` type signatures, `(x) => expr`, `(acc, x) => expr`, and single-parameter `x => expr` composable with `|>` pipelines (`map`, `filter`, `fold`, `any`, `all`).
- **Loops & Control Flow**: Bounded `for item in collection { ... }` / `for idx, item in collection { ... }`, conditional `while cond { ... }` loops, and `break` / `continue` across Go evaluator, bytecode VM, canonical IR `loop` nodes, and Wasm 1.0 binaries.
- **Error Propagation (`?`) & Generics**: Generic functions, structs, and enums (`Option<T>`, `Result<T, E>`) with postfix `?` unwrapping `Option.Some` / `Result.Ok` and early-returning `Option.None` / `Result.Err` across evaluator, VM, and Wasm.
- **Sandboxed Capabilities (`fs`, `shell`, `commands`)**: Read-safe `fs.exists` and `fs.list`, plus `shell.exec` governed by `risk danger` capability declarations, optional `commands [...]` prefix allowlists, and explicit runtime opt-in (`--shell`).
- **Algebraic Enums & Guarded Exhaustive `match`**: Constructors like `Outcome.Ok(val)` and pattern arms with qualified variants (`Outcome.Ok(v) => ...`), scalar variable bindings, literals, optional `when` boolean guards (`v when v > 0 => ...`), `_ => ...`, and block arms `{ ... }`. Guarded arms do not satisfy exhaustiveness without an unguarded fallback or unguarded variant coverage.
- **Embedded Tests (`test`)**: Top-level `test "description" { assert_eq(...) }` blocks executed by `dyadic test` across pure functions and sandboxed workflows.
