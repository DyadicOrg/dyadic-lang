package runtime

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
)

func compileWave2RuntimeIR(t *testing.T, src string) *ir.IRModule {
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
	return mod
}

func TestRuntimeEvalAndWorkflowWave2Parity(t *testing.T) {
	src := `module demo.runtime_wave2

cap Console {
  effect io.write
  risk safe
}

type Counter = {
  x: Int,
}

fn bump_in_fn(start: Int, steps: Int) -> Int {
  let c = Counter { x: start }
  let i = 0
  while i < steps {
    c.x += 5
    i += 1
  }
  c.x
}

fn classify(n: Int) -> Str {
  match n {
    0 => "zero",
    v when v > 10 => "big:${v}",
    v => "small:${v}",
  }
}

workflow main(a: Int, b: Int, flag: Bool) -> Str with [Console] {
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
  let fn_val = bump_in_fn(2, 3)
  let m0 = classify(0)
  let m1 = classify(7)
  let m2 = classify(42)

  let summary = "${msg}|${esc}|len=${len(r1)}/${len(r2)}|in=${in_false},${in_true},${in_map},${in_str}|px=${p.x}|fn=${fn_val}|${m0},${m1},${m2}"
  io.println(summary)
  summary
}
`
	mod := compileWave2RuntimeIR(t, src)
	var out bytes.Buffer
	res, err := Run(context.Background(), mod, "main", map[string]any{
		"a":    int64(3),
		"b":    int64(4),
		"flag": true,
	}, Options{Stdout: &out})
	if err != nil {
		t.Fatalf("runtime.Run failed: %v", err)
	}
	want := "sum=7, ok=true|${raw}|len=5/6|in=false,true,true,true|px=25|fn=17|zero,small:7,big:42"
	got, _ := res.Output.(string)
	if got != want {
		t.Fatalf("runtime output mismatch:\ngot:  %q\nwant: %q", got, want)
	}
	if !strings.Contains(out.String(), want) {
		t.Fatalf("expected stdout %q, got %q", want, out.String())
	}
}
