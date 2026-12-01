package parser

import (
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
)

func TestParserWave2DisambiguationAndPatterns(t *testing.T) {
	src := `module wave2

import contracts
import pkg.colors

fn accept(r: contracts.AuditReport) -> Int {
  let Done = true
  if Done {
    return 1
  }
  if Done {}
  while Done {
    break
  }
  let p = Empty {}
  let q = contracts.AuditReport { ok: true, type: "full" }
  let z = match -1 {
    -1 => "neg_int",
    3.14 => "pi",
    -2.5 => "neg_float",
    colors.Color.Red => "red",
    _ => "other"
  }
  return 0
}
`
	mf, err := ParseFile("wave2.dy", project.KindSource, src)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	if len(mf.Decls) != 1 {
		t.Fatalf("expected 1 decl, got %d", len(mf.Decls))
	}
	fn, ok := mf.Decls[0].(*ast.FuncDecl)
	if !ok {
		t.Fatalf("expected FuncDecl, got %T", mf.Decls[0])
	}
	if fn.Params[0].Type.Name != "contracts.AuditReport" {
		t.Fatalf("expected dotted param type contracts.AuditReport, got %q", fn.Params[0].Type.Name)
	}
	if len(fn.Body) < 7 {
		t.Fatalf("expected >= 7 statements, got %d", len(fn.Body))
	}
	// Empty {} struct literal
	emptyLet, ok := fn.Body[4].(*ast.LetStmt)
	if !ok {
		t.Fatalf("stmt 4: expected LetStmt, got %T", fn.Body[4])
	}
	emptyStruct, ok := emptyLet.Value.(*ast.StructExpr)
	if !ok || emptyStruct.TypeName != "Empty" || len(emptyStruct.Fields) != 0 {
		t.Fatalf("expected Empty{}, got %#v", emptyLet.Value)
	}
	// Qualified contracts.AuditReport { ok: true, type: "full" }
	qualLet, ok := fn.Body[5].(*ast.LetStmt)
	if !ok {
		t.Fatalf("stmt 5: expected LetStmt, got %T", fn.Body[5])
	}
	qualStruct, ok := qualLet.Value.(*ast.StructExpr)
	if !ok || qualStruct.TypeName != "contracts.AuditReport" || len(qualStruct.Fields) != 2 || qualStruct.Fields[1].Name != "type" {
		t.Fatalf("expected contracts.AuditReport{ok, type}, got %#v", qualLet.Value)
	}
	// Match patterns
	matchLet, ok := fn.Body[6].(*ast.LetStmt)
	if !ok {
		t.Fatalf("stmt 6: expected LetStmt, got %T", fn.Body[6])
	}
	me, ok := matchLet.Value.(*ast.MatchExpr)
	if !ok || len(me.Arms) != 5 {
		t.Fatalf("expected 5 match arms, got %#v", matchLet.Value)
	}
	if me.Arms[0].Pattern != "-1" || me.Arms[0].LitKind != "int" {
		t.Fatalf("arm 0 mismatch: %+v", me.Arms[0])
	}
	if me.Arms[1].Pattern != "3.14" || me.Arms[1].LitKind != "float" {
		t.Fatalf("arm 1 mismatch: %+v", me.Arms[1])
	}
	if me.Arms[2].Pattern != "-2.5" || me.Arms[2].LitKind != "float" {
		t.Fatalf("arm 2 mismatch: %+v", me.Arms[2])
	}
	if me.Arms[3].EnumName != "colors.Color" || me.Arms[3].Pattern != "Red" {
		t.Fatalf("arm 3 qualified enum mismatch: %+v", me.Arms[3])
	}
}
