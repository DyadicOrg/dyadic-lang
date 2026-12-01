package ir

import (
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
)

func compileWave2Module(t *testing.T, src string) *IRModule {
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
	mod, err := Compile(prog)
	if err != nil {
		t.Fatalf("ir.Compile failed: %v", err)
	}
	return mod
}

func exprContainsCall(e IRExpr, name string) bool {
	if e.Kind == "call" && e.Name == name {
		return true
	}
	for _, a := range e.Args {
		if exprContainsCall(a, name) {
			return true
		}
	}
	for _, st := range e.Then {
		if st.Expr != nil && exprContainsCall(*st.Expr, name) {
			return true
		}
	}
	for _, st := range e.Else {
		if st.Expr != nil && exprContainsCall(*st.Expr, name) {
			return true
		}
	}
	return false
}

func exprContainsOp(e IRExpr, op string) bool {
	if e.Kind == "binary" && e.Name == op {
		return true
	}
	for _, a := range e.Args {
		if exprContainsOp(a, op) {
			return true
		}
	}
	return false
}

func TestIRLowerWave2Constructs(t *testing.T) {
	src := `module demo.ir_wave2

cap Console {
  effect io.write
  risk safe
}

type Counter = {
  value: Int,
}

pub fn check(c: Counter, xs: List<Int>, mp: Map<Str, Int>, s: Str, n: Int) -> Str {
  let msg = "n=${n + 1}"
  let r = 0..=3
  let m1 = 1 in xs
  let m2 = "k" in mp
  let m3 = "n=" in msg
  c.value += 2
  match len(r) {
    v when m1 && m2 && m3 && v > 0 => msg + str(c.value) + s,
    _ => "empty",
  }
}

workflow main() -> Int with [Console] {
  let c = Counter { value: 1 }
  c.value += 4
  let i = 0
  while i < 2 {
    c.value += 1
    i += 1
  }
  io.println("val=" + str(c.value))
  c.value
}
`
	mod := compileWave2Module(t, src)
	if len(mod.Types) != 1 || mod.Types[0].Name != "Counter" || len(mod.Types[0].Fields) != 1 {
		t.Fatalf("expected Counter struct in IRModule.Types, got %+v", mod.Types)
	}
	if len(mod.Functions) < 1 {
		t.Fatalf("expected compiled functions, got none")
	}
	fn := mod.Functions[0]
	if fn.Body[0].Expr == nil || !exprContainsOp(*fn.Body[0].Expr, "+") || !exprContainsCall(*fn.Body[0].Expr, "str") {
		t.Fatalf("expected InterpStringExpr to lower to IR '+' and str(...), got %+v", fn.Body[0].Expr)
	}
	if fn.Body[1].Expr == nil || !exprContainsCall(*fn.Body[1].Expr, "range") {
		t.Fatalf("expected ..= range to lower to IR range(...), got %+v", fn.Body[1].Expr)
	}
	if fn.Body[2].Expr == nil || !exprContainsCall(*fn.Body[2].Expr, "contains") {
		t.Fatalf("expected list membership to lower to IR contains(...), got %+v", fn.Body[2].Expr)
	}
	if fn.Body[3].Expr == nil || !exprContainsCall(*fn.Body[3].Expr, "has_key") {
		t.Fatalf("expected map membership to lower to IR has_key(...), got %+v", fn.Body[3].Expr)
	}
	if fn.Body[4].Expr == nil || !exprContainsCall(*fn.Body[4].Expr, "contains") {
		t.Fatalf("expected string membership to lower to IR contains(...), got %+v", fn.Body[4].Expr)
	}
	if fn.Body[5].Kind != "field_assign" || fn.Body[5].Name != "c" || fn.Body[5].IndexName != "value" {
		t.Fatalf("expected field_assign IRStmt for c.value, got %+v", fn.Body[5])
	}
	lastStmt := fn.Body[len(fn.Body)-1]
	if lastStmt.Expr == nil || lastStmt.Expr.Kind != "match" || len(lastStmt.Expr.Arms) != 2 || lastStmt.Expr.Arms[0].Guard == nil {
		t.Fatalf("expected match with IRMatchArm.Guard, got %+v", lastStmt.Expr)
	}

	if len(mod.Graphs) != 1 {
		t.Fatalf("expected 1 workflow graph, got %d", len(mod.Graphs))
	}
	g := mod.Graphs[0]
	foundFieldSet := false
	foundLoopC := false
	for _, n := range g.Nodes {
		if n.Symbol == "__field_set" {
			foundFieldSet = true
		}
		if n.Op == "loop" {
			for _, outName := range n.LoopOut {
				if outName == "c" {
					foundLoopC = true
				}
			}
		}
	}
	if !foundFieldSet {
		t.Fatalf("expected __field_set workflow DAG node, nodes=%+v", g.Nodes)
	}
	if !foundLoopC {
		t.Fatalf("expected loop node to propagate modified struct 'c' in LoopOut, nodes=%+v", g.Nodes)
	}
}

func TestOptimizeModuleConstantFoldingDeadBranchesAndPurity(t *testing.T) {
	src := `module demo.opt

cap Console {
  effect io.write
  risk safe
}

pub fn folded(x: Int, y: Bool, z: Bool) -> Int {
  let c = 2 + 3 * 4
  let s = "a" + "b"
  let b = !false
  let id1 = x + 0
  let id2 = id1 * 1
  let zero = id2 * 0
  let t1 = true && y
  let t2 = false || z
  while false {
    let dead = len(s)
  }
  if b && len(s) == 2 {
    let inner = if false { 99 } else { c + zero }
    return inner
  } else {
    return 999
  }
  return 777
}

pub fn dead_tail(x: Int) -> Int {
  return x + 1
  let unreachable = x + 2
  return unreachable
}

workflow main(x: Int) -> Int with [Console] {
  let unused_pure = 10 + 20
  let alive = x + 0
  io.println("alive")
  if false {
    99
  } else {
    alive
  }
}
`
	orig := compileWave2Module(t, src)
	opt, err := OptimizeModule(orig)
	if err != nil {
		t.Fatalf("OptimizeModule failed: %v", err)
	}
	if opt.ReviewSHA256 == "" || opt.SourceSHA256 != orig.SourceSHA256 {
		t.Fatalf("invalid module hashes after OptimizeModule: orig=%s opt=%s", orig.ReviewSHA256, opt.ReviewSHA256)
	}

	var fFn, dtFn *IRFunction
	for i := range opt.Functions {
		switch opt.Functions[i].Name {
		case "folded":
			fFn = &opt.Functions[i]
		case "dead_tail":
			dtFn = &opt.Functions[i]
		}
	}
	if fFn == nil || dtFn == nil {
		t.Fatalf("missing expected functions after optimization")
	}
	for _, st := range fFn.Body {
		if st.Kind == "while" {
			t.Fatalf("expected 'while false' dead loop to be pruned, got %+v", st)
		}
	}
	if len(dtFn.Body) != 1 || dtFn.Body[0].Kind != "return" {
		t.Fatalf("expected post-return statements in dead_tail to be pruned to 1 return, got %+v", dtFn.Body)
	}
	// Check constant folding on `let c = 2 + 3 * 4` -> literal 14
	if fFn.Body[0].Expr == nil || fFn.Body[0].Expr.Kind != "lit" || fFn.Body[0].Expr.Value != int64(14) {
		t.Fatalf("expected constant folded 14 for c, got %+v", fFn.Body[0].Expr)
	}
	// Check algebraic identity `let id1 = x + 0` -> var x
	if fFn.Body[3].Expr == nil || fFn.Body[3].Expr.Kind != "var" || fFn.Body[3].Expr.Name != "x" {
		t.Fatalf("expected x + 0 to simplify to var x, got %+v", fFn.Body[3].Expr)
	}
	// Check `let zero = id2 * 0` -> lit 0
	if fFn.Body[5].Expr == nil || fFn.Body[5].Expr.Kind != "lit" || fFn.Body[5].Expr.Value != int64(0) {
		t.Fatalf("expected id2 * 0 to simplify to 0, got %+v", fFn.Body[5].Expr)
	}

	// Unreachable pure DAG node `unused_pure` should be trimmed, while effectful `io.println` stays.
	g := opt.Graphs[0]
	for _, n := range g.Nodes {
		if n.Bind == "unused_pure" {
			t.Fatalf("expected unreachable pure node unused_pure to be pruned, nodes=%+v", g.Nodes)
		}
		if n.ContentHash == "" {
			t.Fatalf("expected recomputed non-empty ContentHash on node %+v", n)
		}
	}
	if len(g.Nodes) >= len(orig.Graphs[0].Nodes) {
		t.Fatalf("expected fewer graph nodes after pruning unused_pure: orig=%d opt=%d", len(orig.Graphs[0].Nodes), len(g.Nodes))
	}
}

func TestOptimizeModuleMatchFoldingAndBoolIdentities(t *testing.T) {
	src := `module demo.opt_match

cap Console {
  effect io.write
  risk safe
}

pub fn eval_match_and_bools(a: Bool, x: Int) -> Int {
  let double_not = !!a
  let and_true = a && true
  let or_false = a || false
  let m = match 2 {
    1 => 100,
    2 when false => 200,
    2 => 42,
    v when v > 0 => 77,
    _ => 99,
  }
  let base = if double_not == and_true && or_false == a { m } else { 0 }
  base + x
}

workflow main(x: Int) -> Int with [Console] {
  let skipped = 10 when false
  io.println("x=" + str(x))
  eval_match_and_bools(true, x) + skipped
}
`
	orig := compileWave2Module(t, src)
	opt, err := OptimizeModule(orig)
	if err != nil {
		t.Fatalf("OptimizeModule failed: %v", err)
	}
	var fn *IRFunction
	for i := range opt.Functions {
		if opt.Functions[i].Name == "eval_match_and_bools" {
			fn = &opt.Functions[i]
			break
		}
	}
	if fn == nil {
		t.Fatalf("missing eval_match_and_bools")
	}
	// !!a -> a
	if fn.Body[0].Expr == nil || fn.Body[0].Expr.Kind != "var" || fn.Body[0].Expr.Name != "a" {
		t.Fatalf("expected !!a to fold to var a, got %+v", fn.Body[0].Expr)
	}
	// a && true -> a
	if fn.Body[1].Expr == nil || fn.Body[1].Expr.Kind != "var" || fn.Body[1].Expr.Name != "a" {
		t.Fatalf("expected a && true to fold to var a, got %+v", fn.Body[1].Expr)
	}
	// a || false -> a
	if fn.Body[2].Expr == nil || fn.Body[2].Expr.Kind != "var" || fn.Body[2].Expr.Name != "a" {
		t.Fatalf("expected a || false to fold to var a, got %+v", fn.Body[2].Expr)
	}
	// match 2 with pruned false-guard arm should fold to lit 42
	if fn.Body[3].Expr == nil || fn.Body[3].Expr.Kind != "lit" || fn.Body[3].Expr.Value != int64(42) {
		t.Fatalf("expected constant match 2 to fold to lit 42, got %+v", fn.Body[3].Expr)
	}
	if len(opt.Graphs) != 1 {
		t.Fatalf("expected 1 workflow graph, got %d", len(opt.Graphs))
	}
	for _, n := range opt.Graphs[0].Nodes {
		if n.ContentHash == "" {
			t.Fatalf("missing ContentHash after optimization on node %+v", n)
		}
	}
}
