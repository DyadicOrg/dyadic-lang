package parser

import (
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
)

func TestParseAllSpecializedFormats(t *testing.T) {
	dyt := `module demo.contracts

pub cap WebRead {
  effect net.read
  hosts ["dyadic.app"]
  risk read
}

pub type SearchHit = {
  title: Str,
  url: Str,
}

pub speculatable fx web_fetch(url: Str) -> Tainted<Str> with [WebRead]
`
	if _, err := ParseFile("contracts.dyt", project.KindTypes, dyt); err != nil {
		t.Fatalf("expected valid .dyt, got %v", err)
	}

	if _, err := ParseFile("bad.dyt", project.KindTypes, `pub fn nope() -> Int { 1 }`); err == nil {
		t.Fatal("expected .dyt with function body to fail")
	}

	dys := `system demo.runtime
mode enforce
audit write_ahead

budget default {
  calls: 8
  nodes: 32
  concurrency: 4
  cost: 0.25 USD
  wall: 30s
}

role reason {
  model: "dyadic/reason-v1"
  fallback: ["dyadic/fast-v1"]
  free_only: false
}

allow WebRead
`
	mfSys, err := ParseFile("policy.dys", project.KindSystem, dys)
	if err != nil {
		t.Fatalf("expected valid .dys, got %v", err)
	}
	if mfSys.Mode != "enforce" || mfSys.Audit != "write_ahead" || len(mfSys.Rules) != 1 {
		t.Fatalf("unexpected .dys parsed values: %+v", mfSys)
	}

	dyw := `workflow run_audit(url: Str) -> Str with [WebRead] {
  agent analyst using role.reason with [WebRead] {
    instructions: "Check docs carefully."
  }
  let raw = net.fetch(url) when len(url) > 0 retry 2 backoff 1s timeout 5s on failure stop
  let safe = verify(raw)
  agent.run(analyst, safe)
}
`
	mfW, err := ParseFile("flow.dyw", project.KindWorkflow, dyw)
	if err != nil {
		t.Fatalf("expected valid .dyw, got %v", err)
	}
	wf := mfW.Decls[0].(*ast.FuncDecl)
	if !wf.Workflow || len(wf.Agents) != 1 || len(wf.Body) != 3 {
		t.Fatalf("unexpected workflow structure: %+v", wf)
	}
}
