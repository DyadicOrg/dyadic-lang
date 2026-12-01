package vm

import (
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
)

func compileVMModule(t *testing.T, src string) *BytecodeModule {
	t.Helper()
	mf, err := parser.ParseFile("vm_wave2.dy", project.KindSource, src)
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
		t.Fatalf("compile VM: %v", err)
	}
	return bm
}

func TestVMNestedClosuresDynamicCallsStringsAndForwardFns(t *testing.T) {
	src := `module vm_wave2

pub fn entry() -> Str {
  let sum = forward_add(10, 5)
  let c = make_curried(3)(4)(5)
  let direct = ((x: Int) => x * 2)(6)
  let f = 2.5
  let s = concat("a", "b")
  let inv = !false
  let n = str_len(s)
  let has = contains_str("hello world", "world")
  let js = json_encode_value({"sum": sum, "c": c, "direct": direct})
  let fs = to_str(f)
  let xs = push([], 1)
  return s + "|" + fs + "|" + to_str(inv) + "|" + to_str(n) + "|" + to_str(has) + "|" + to_str(len(xs)) + "|" + js
}

fn forward_add(a: Int, b: Int) -> Int {
  return a + b
}

fn make_curried(a: Int) -> fn(Int) -> fn(Int) -> Int {
  return (b: Int) => (c: Int) => a + b + c
}
`
	bm := compileVMModule(t, src)
	got, err := Execute(bm, "entry", nil, 0)
	if err != nil {
		t.Fatalf("VM Execute failed: %v", err)
	}
	want := `ab|2.5|true|2|true|1|{"c":12,"direct":12,"sum":15}`
	if got != want {
		t.Fatalf("VM entry = %#v, want %#v", got, want)
	}

	// Verify captured closure call inside another closure ("cb(x)" where cb is in captured, not slotMap)
	cbSrc := `module vm_captured_call
pub fn apply_outer(n: Int) -> Int {
  let cb = (x: Int) => x + 7
  let inner = (y: Int) => cb(y) * 2
  return inner(n)
}
`
	cbBM := compileVMModule(t, cbSrc)
	got2, err := Execute(cbBM, "apply_outer", []any{int64(3)}, 0)
	if err != nil {
		t.Fatalf("apply_outer failed: %v", err)
	}
	if got2 != int64(20) {
		t.Fatalf("apply_outer(3) = %#v, want 20", got2)
	}
}
