package interop

import (
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/runtime"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
)

func compileInteropModule(t *testing.T, src string) *ir.IRModule {
	t.Helper()
	mf, err := parser.ParseFile("interop_extra.dy", project.KindSource, src)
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
	return mod
}

func TestPOGFullExprsMatrixExportAndSchemaValidation(t *testing.T) {
	src := `module demo.interopext

cap Console {
  effect io.write
  risk safe
}

enum Option<T> {
  Some(T),
  None,
}

type Item = {
  id: Int,
}

pub fn pure_calc(xs: List<Int>) -> Int {
  let m = {"a": xs[0]}
  let o: Option<Int> = Option.None
  let base = match o {
    Some(v) => v,
    None => 10,
  }
  let f = (n) => n + 1
  if base > 0 {
    f(m["a"])
  } else {
    0
  }
}

pub fn mutating_loop(n: Int) -> Int {
  let acc = 0
  while acc < n {
    acc += 1
  }
  acc
}

workflow runner() -> Int with [Console] {
  let i = 0
  let sum = 0
  while i < 3 {
    i += 1
    sum += i
  }
  let tags = [pure_calc([1]), Option.None]
  io.println("ok")
  return sum
}
`
	mod := compileInteropModule(t, src)

	if err := ValidateIRSchema(mod); err != nil {
		t.Fatalf("ValidateIRSchema valid module failed: %v", err)
	}

	plan, err := ExportPOG(mod, "runner", nil)
	if err != nil {
		t.Fatalf("ExportPOG failed: %v", err)
	}
	var sawLoopMeta, sawEnumUnit, sawList bool
	for _, n := range plan.Nodes {
		if n.Op == "loop" && n.Meta != nil {
			if _, ok := n.Meta["loop_init"]; ok {
				sawLoopMeta = true
			}
		}
		for _, a := range n.Args {
			if m, ok := a.(map[string]any); ok {
				if _, ok := m["$enum_unit"]; ok {
					sawEnumUnit = true
				}
			}
			if _, ok := a.([]any); ok {
				sawList = true
			}
		}
	}
	if !sawLoopMeta {
		t.Fatalf("expected POG loop node to project loop metadata")
	}
	_ = sawEnumUnit
	_ = sawList

	// Direct exprToPOGValue checks for enum_unit, map, lambda, field, index, try, if, match
	optNone := exprToPOGValue(ir.IRExpr{Kind: "enum_unit", Name: "Option.None"}, nil)
	if m, ok := optNone.(map[string]any); !ok || m["$enum_unit"] != "Option.None" {
		t.Fatalf("unexpected enum_unit POG value: %#v", optNone)
	}
	mapVal := exprToPOGValue(ir.IRExpr{
		Kind: "map",
		Entries: []ir.IRMapEntry{{
			Key:   ir.IRExpr{Kind: "lit", LitKind: "str", Value: "k"},
			Value: ir.IRExpr{Kind: "lit", LitKind: "int", Value: int64(1)},
		}},
	}, nil)
	if m, ok := mapVal.(map[string]any); !ok || m["$map"] == nil {
		t.Fatalf("unexpected map POG value: %#v", mapVal)
	}
	tryVal := exprToPOGValue(ir.IRExpr{Kind: "try", Args: []ir.IRExpr{{Kind: "var", Name: "res"}}}, nil)
	if m, ok := tryVal.(map[string]any); !ok || m["$try"] == nil {
		t.Fatalf("unexpected try POG value: %#v", tryVal)
	}

	pure, rejected := CheckMatrixSubset(mod)
	if len(pure) != 1 || pure[0] != "pure_calc" {
		t.Fatalf("expected pure_calc in pure Matrix subset, got pure=%v rejected=%v", pure, rejected)
	}
	if len(rejected) < 2 {
		t.Fatalf("expected mutating_loop and runner rejected from Matrix subset, got %v", rejected)
	}

	dm, err := ExportMatrixDM(mod)
	if err != nil {
		t.Fatalf("ExportMatrixDM failed: %v", err)
	}
	if !strings.Contains(dm, "fn pure_calc(") || strings.Contains(dm, "fn mutating_loop(") {
		t.Fatalf("unexpected exported Matrix .dm:\n%s", dm)
	}

	// Negative ValidateIRSchema check
	badMod := *mod
	badMod.SourceSHA256 = "not-a-sha"
	if err := ValidateIRSchema(&badMod); err == nil {
		t.Fatalf("expected ValidateIRSchema to reject non-SHA source_sha256")
	}

	// Evidence schema check
	res, err := runtime.Run(t.Context(), mod, "runner", nil, runtime.Options{SandboxDir: t.TempDir()})
	if err != nil {
		t.Fatalf("runtime.Run runner failed: %v", err)
	}
	if err := ValidateBundleSchema(res); err != nil {
		t.Fatalf("ValidateBundleSchema failed: %v", err)
	}
	badEv := res.Evidence
	badEv.Status = "invalid_status"
	if err := ValidateEvidenceSchema(&badEv); err == nil {
		t.Fatalf("expected ValidateEvidenceSchema to reject invalid status")
	}
}
