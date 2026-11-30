package interop

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
)

func TestExportPOGAndMatrixSubsetCheck(t *testing.T) {
	src := `module demo.bridge

cap WebRead {
  effect net.read
  risk read
}

fn add_one(x: Int) -> Int {
  x + 1
}

workflow fetch(url: Str) -> Tainted<Str> with [WebRead] {
  net.fetch(url)
}
`
	mf, err := parser.ParseFile("bridge.dy", project.KindSource, src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	prog, err := types.Check(nil, []*ast.ModuleFile{mf})
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	mod, err := ir.Compile(prog)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}

	plan, err := ExportPOG(mod, "fetch", map[string]any{"url": "https://dyadic.app"})
	if err != nil {
		t.Fatalf("ExportPOG: %v", err)
	}
	raw, _ := json.Marshal(plan)
	if !strings.Contains(string(raw), `"speculate":true`) || !strings.Contains(string(raw), `"https://dyadic.app"`) {
		t.Fatalf("unexpected POG plan JSON: %s", string(raw))
	}

	pure, rejected := CheckMatrixSubset(mod)
	if len(pure) != 1 || pure[0] != "add_one" {
		t.Fatalf("expected add_one in pure Matrix subset, got %v", pure)
	}
	if len(rejected) != 1 || !strings.Contains(rejected[0], "fetch") {
		t.Fatalf("expected fetch excluded from pure subset, got %v", rejected)
	}
}
