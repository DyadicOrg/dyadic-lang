package interop

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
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

func TestSubmitPOGHTTPClient(t *testing.T) {
	var gotAuth string
	var gotPath string
	var gotBody string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"run_id":"run_pog_123","status":"accepted"}`))
	}))
	defer srv.Close()

	plan := &POGPlan{
		Schema:    "dyadic.pog.plan/1",
		Module:    "demo.submit",
		Graph:     "main",
		ReviewSHA: "abc123",
		Nodes:     []POGNode{{ID: "step_1", Op: "const", ContentHash: "h1"}},
	}

	res, err := SubmitPOG(context.Background(), srv.URL, "secret-token", plan)
	if err != nil {
		t.Fatalf("SubmitPOG failed: %v", err)
	}
	if gotPath != "/v1/pog" {
		t.Fatalf("expected /v1/pog request path, got %q", gotPath)
	}
	if gotAuth != "Bearer secret-token" {
		t.Fatalf("expected Bearer auth header, got %q", gotAuth)
	}
	if !strings.Contains(gotBody, `"dyadic.pog.plan/1"`) {
		t.Fatalf("expected serialized plan in body, got %s", gotBody)
	}
	if res["run_id"] != "run_pog_123" || res["status"] != "accepted" {
		t.Fatalf("unexpected decoded server response: %+v", res)
	}
}
