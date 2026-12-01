package vm

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
)

func TestBytecodeCompilerVMClosuresEnumsLoopsAndMatch(t *testing.T) {
	src := `module demo.vm

pub enum Outcome {
  Ok(Int),
  Err(Str),
}

pub fn fib(n: Int) -> Int {
  if n <= 1 {
    n
  } else {
    fib(n - 1) + fib(n - 2)
  }
}

pub fn sum_evens(limit: Int) -> Int {
  let acc: Int = 0
  for i in range(0, limit) {
    if i % 2 == 0 {
      acc = acc + i
    }
  }
  acc
}

pub fn pipeline_score(xs: List<Int>) -> Int {
  xs |> filter(x => x > 1) |> map(x => x * 3) |> sum()
}

pub fn handle(o: Outcome) -> Int {
  match o {
    Outcome.Ok(n) => n * 2,
    Outcome.Err(_) => -1,
  }
}

pub fn make_ok(v: Int) -> Outcome {
  Outcome.Ok(v)
}
`
	mf, err := parser.ParseFile("vm.dy", project.KindSource, src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	prog, err := types.Check(nil, []*ast.ModuleFile{mf})
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	mod, err := ir.Compile(prog)
	if err != nil {
		t.Fatalf("compile IR: %v", err)
	}
	bm, err := Compile(mod)
	if err != nil {
		t.Fatalf("compile bytecode: %v", err)
	}

	if v, err := Execute(bm, "fib", []any{int64(8)}, 0); err != nil || v != int64(21) {
		t.Fatalf("fib(8) got (%v, %v), want 21", v, err)
	}
	if v, err := Execute(bm, "sum_evens", []any{int64(10)}, 0); err != nil || v != int64(20) {
		t.Fatalf("sum_evens(10) got (%v, %v), want 20", v, err)
	}
	if v, err := Execute(bm, "pipeline_score", []any{[]any{int64(1), int64(2), int64(4)}}, 0); err != nil || v != int64(18) {
		t.Fatalf("pipeline_score got (%v, %v), want 18", v, err)
	}
	ev, err := Execute(bm, "make_ok", []any{int64(21)}, 0)
	if err != nil {
		t.Fatalf("make_ok: %v", err)
	}
	if v, err := Execute(bm, "handle", []any{ev}, 0); err != nil || v != int64(42) {
		t.Fatalf("handle(Ok(21)) got (%v, %v), want 42", v, err)
	}

	disasm := Disassemble(bm)
	if !strings.Contains(disasm, "fn fib(n):") || !strings.Contains(disasm, "CALL") {
		t.Fatalf("unexpected disassembly:\n%s", disasm)
	}
}

func TestVMWhileBreakContinueIndexAssignTryAndDYBCRoundTrip(t *testing.T) {
	src := `module demo.vm.ext

pub enum Option<T> {
  Some(T),
  None,
}

pub enum Result<T, E> {
  Ok(T),
  Err(E),
}

pub fn while_loop_ops(limit: Int) -> Int {
  let m: Map<Str, Int> = {"sum": 0}
  let xs: List<Int> = [10, 20, 30]
  xs[1] = 25
  let i = 0
  while i < limit {
    i += 1
    if i == 2 {
      continue
    }
    if i == 5 {
      break
    }
    m["sum"] += i
  }
  m["sum"] + xs[1]
}

fn add_opt(a: Option<Int>, b: Option<Int>) -> Option<Int> {
  let x = a?
  let y = b?
  Option.Some(x + y)
}

pub fn test_try_opt(has_b: Bool) -> Int {
  let r = if has_b {
    add_opt(Option.Some(10), Option.Some(32))
  } else {
    add_opt(Option.Some(10), Option.None)
  }
  match r {
    Some(v) => v,
    None => -1,
  }
}

fn parse_pair(a: Result<Int, Str>, b: Result<Int, Str>) -> Result<Int, Str> {
  let x = a?
  let y = b?
  Result.Ok(x * y)
}

pub fn test_try_res(fail_second: Bool) -> Int {
  let r = if fail_second {
    parse_pair(Result.Ok(6), Result.Err("bad"))
  } else {
    parse_pair(Result.Ok(6), Result.Ok(7))
  }
  match r {
    Ok(v) => v,
    Err(_) => -99,
  }
}

pub fn str_and_map_builtins() -> Str {
  let m: Map<Str, Int> = {"b": 2, "a": 1}
  let k = keys(m)
  let s = upper(trim("  dyadic  "))
  if starts_with(s, "DY") && ends_with(s, "IC") && has_key(m, "a") && len(k) == 2 {
    replace(lower(s), "dyadic", "ok")
  } else {
    "fail"
  }
}
`
	mf, err := parser.ParseFile("vm_ext.dy", project.KindSource, src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	prog, err := types.Check(nil, []*ast.ModuleFile{mf})
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	mod, err := ir.Compile(prog)
	if err != nil {
		t.Fatalf("compile IR: %v", err)
	}
	bm, err := Compile(mod)
	if err != nil {
		t.Fatalf("compile bytecode: %v", err)
	}

	dybcPath := filepath.Join(t.TempDir(), "ext.dybc")
	raw, err := json.MarshalIndent(bm, "", "  ")
	if err != nil {
		t.Fatalf("marshal dybc: %v", err)
	}
	if err := os.WriteFile(dybcPath, raw, 0o644); err != nil {
		t.Fatalf("write dybc: %v", err)
	}
	loaded, err := ReadDYBC(dybcPath)
	if err != nil {
		t.Fatalf("ReadDYBC: %v", err)
	}

	// (1 + 3 + 4) + 25 = 33
	if v, err := Execute(loaded, "while_loop_ops", []any{int64(10)}, 0); err != nil || v != int64(33) {
		t.Fatalf("while_loop_ops(10) got (%v, %v), want 33", v, err)
	}
	if v, err := Execute(loaded, "test_try_opt", []any{true}, 0); err != nil || v != int64(42) {
		t.Fatalf("test_try_opt(true) got (%v, %v), want 42", v, err)
	}
	if v, err := Execute(loaded, "test_try_opt", []any{false}, 0); err != nil || v != int64(-1) {
		t.Fatalf("test_try_opt(false) got (%v, %v), want -1", v, err)
	}
	if v, err := Execute(loaded, "test_try_res", []any{false}, 0); err != nil || v != int64(42) {
		t.Fatalf("test_try_res(false) got (%v, %v), want 42", v, err)
	}
	if v, err := Execute(loaded, "test_try_res", []any{true}, 0); err != nil || v != int64(-99) {
		t.Fatalf("test_try_res(true) got (%v, %v), want -99", v, err)
	}
	if v, err := Execute(loaded, "str_and_map_builtins", nil, 0); err != nil || v != "ok" {
		t.Fatalf("str_and_map_builtins() got (%v, %v), want ok", v, err)
	}
}
