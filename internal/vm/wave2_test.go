package vm

import (
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
)

func compileWave2VM(t *testing.T, src string) *BytecodeModule {
	t.Helper()
	mf, err := parser.ParseFile("main.dy", project.KindSource, src)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	ws := &project.Workspace{
		Files: []project.SourceFile{{RelPath: "main.dy", Kind: project.KindSource, Content: src}},
	}
	prog, err := types.Check(ws, []*ast.ModuleFile{mf})
	if err != nil {
		t.Fatalf("types.Check failed: %v", err)
	}
	mod, err := ir.Compile(prog)
	if err != nil {
		t.Fatalf("ir.Compile failed: %v", err)
	}
	bm, err := Compile(mod)
	if err != nil {
		t.Fatalf("vm.Compile failed: %v", err)
	}
	return bm
}

func TestVMWave2FeaturesParity(t *testing.T) {
	src := `module demo.vm_wave2

type Counter = {
  x: Int,
}

fn classify(n: Int) -> Str {
  match n {
    0 => "zero",
    v when v > 10 => "big:${v}",
    v => "small:${v}",
  }
}

pub fn eval_all(a: Int, b: Int, flag: Bool) -> Str {
  let msg = "sum=${a + b}, ok=${flag}"
  let esc = "\${raw}"
  let r1 = 0..5
  let r2 = 0..=5
  let xs = [1, 20]
  let mp = {"k": 1}
  let in_false = 2 in xs
  let in_true = 20 in xs
  let in_map = "k" in mp
  let in_str = "ell" in "hello"

  let p = Counter { x: 10 }
  p.x += 5
  let k = 0
  while k < 2 {
    p.x += 5
    k += 1
  }
  let m0 = classify(0)
  let m1 = classify(7)
  let m2 = classify(42)

  "${msg}|${esc}|len=${len(r1)}/${len(r2)}|in=${in_false},${in_true},${in_map},${in_str}|px=${p.x}|${m0},${m1},${m2}"
}
`
	bm := compileWave2VM(t, src)
	got, err := Execute(bm, "eval_all", []any{int64(3), int64(4), true}, 50000)
	if err != nil {
		t.Fatalf("vm.Execute failed: %v", err)
	}
	want := "sum=7, ok=true|${raw}|len=5/6|in=false,true,true,true|px=25|zero,small:7,big:42"
	if got != want {
		t.Fatalf("VM output mismatch:\ngot:  %q\nwant: %q", got, want)
	}
}
