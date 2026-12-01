package parser

import (
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
)

func TestParseWave2Features(t *testing.T) {
	src := `module demo.wave2

type Point = {
  x: Int,
  y: Int,
}

pub fn check(p: Point, xs: List<Int>, mp: Map<Str, Int>, n: Int) -> Str {
  let msg = "hi ${n + 1}"
  let esc = "\${raw}"
  let r1 = 0..5
  let r2 = 0..=5
  let b1 = 3 in xs
  let b2 = "k" in mp
  let b3 = "sub" in msg
  p.x = 10
  p.x += 2
  match n {
    0 => "zero",
    v when v > 10 => "big:${v}",
    v => "small:" + str(v),
  }
}
`
	mf, err := ParseFile("wave2.dy", project.KindSource, src)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	if len(mf.Decls) < 2 {
		t.Fatalf("expected type and fn decls, got %d", len(mf.Decls))
	}
	fn, ok := mf.Decls[1].(*ast.FuncDecl)
	if !ok {
		t.Fatalf("expected *ast.FuncDecl, got %T", mf.Decls[1])
	}
	if len(fn.Body) != 10 {
		t.Fatalf("expected 10 statements in fn.Body, got %d", len(fn.Body))
	}

	letMsg := fn.Body[0].(*ast.LetStmt)
	interp, ok := letMsg.Value.(*ast.InterpStringExpr)
	if !ok || len(interp.Parts) != 2 {
		t.Fatalf("expected InterpStringExpr with 2 parts, got %#v", letMsg.Value)
	}

	letEsc := fn.Body[1].(*ast.LetStmt)
	litEsc, ok := letEsc.Value.(*ast.LiteralExpr)
	if !ok || litEsc.Kind != "string" || litEsc.Value != "${raw}" {
		t.Fatalf("expected escaped literal string ${raw}, got %#v", letEsc.Value)
	}

	letR1 := fn.Body[2].(*ast.LetStmt)
	if bin, ok := letR1.Value.(*ast.BinaryExpr); !ok || bin.Op != ".." {
		t.Fatalf("expected .. range BinaryExpr, got %#v", letR1.Value)
	}
	letR2 := fn.Body[3].(*ast.LetStmt)
	if bin, ok := letR2.Value.(*ast.BinaryExpr); !ok || bin.Op != "..=" {
		t.Fatalf("expected ..= range BinaryExpr, got %#v", letR2.Value)
	}

	for _, idx := range []int{4, 5, 6} {
		letIn := fn.Body[idx].(*ast.LetStmt)
		if bin, ok := letIn.Value.(*ast.BinaryExpr); !ok || bin.Op != "in" {
			t.Fatalf("stmt %d: expected 'in' BinaryExpr, got %#v", idx, letIn.Value)
		}
	}

	fa1, ok := fn.Body[7].(*ast.FieldAssignStmt)
	if !ok || fa1.Field != "x" {
		t.Fatalf("expected FieldAssignStmt for x, got %#v", fn.Body[7])
	}
	fa2, ok := fn.Body[8].(*ast.FieldAssignStmt)
	if !ok || fa2.Field != "x" {
		t.Fatalf("expected compound FieldAssignStmt for x, got %#v", fn.Body[8])
	}
	if bin, ok := fa2.Value.(*ast.BinaryExpr); !ok || bin.Op != "+" {
		t.Fatalf("expected lowered '+' BinaryExpr on p.x += 2, got %#v", fa2.Value)
	}

	matchStmt := fn.Body[9].(*ast.ExprStmt)
	me, ok := matchStmt.Expr.(*ast.MatchExpr)
	if !ok || len(me.Arms) != 3 {
		t.Fatalf("expected MatchExpr with 3 arms, got %#v", matchStmt.Expr)
	}
	if me.Arms[1].Pattern != "v" || me.Arms[1].Guard == nil {
		t.Fatalf("expected scalar var 'v' with when guard in arm 1, got %+v", me.Arms[1])
	}
}
