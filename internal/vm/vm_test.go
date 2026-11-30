package vm

import (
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
