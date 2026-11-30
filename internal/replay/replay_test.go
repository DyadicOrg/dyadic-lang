package replay

import (
	"context"
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/runtime"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
)

func mustCompile(t *testing.T, src string) *ir.IRModule {
	t.Helper()
	mf, err := parser.ParseFile("flow.dy", project.KindSource, src)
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
	return mod
}

func TestSelectiveReplayPreservesCleanNodesAndBlocksChangedMutation(t *testing.T) {
	srcV1 := `module demo.replay

cap WebRead {
  effect net.read
  hosts ["dyadic.app"]
  risk read
}

cap DiskWrite {
  effect fs.write
  paths ["out/**"]
  risk mutate
}

workflow pipe(url: Str) -> Str with [WebRead, DiskWrite] {
  let raw = net.fetch(url)
  let clean = verify(raw)
  fs.write("out/report.txt", "header: " + clean)
  clean
}
`
	srcV2 := `module demo.replay

cap WebRead {
  effect net.read
  hosts ["dyadic.app"]
  risk read
}

cap DiskWrite {
  effect fs.write
  paths ["out/**"]
  risk mutate
}

workflow pipe(url: Str) -> Str with [WebRead, DiskWrite] {
  let raw = net.fetch(url)
  let clean = verify(raw)
  fs.write("out/report.txt", "updated header: " + clean)
  clean
}
`
	modV1 := mustCompile(t, srcV1)
	sandbox := t.TempDir()
	traceV1, err := runtime.Run(context.Background(), modV1, "pipe", map[string]any{
		"url": "https://dyadic.app/notes",
	}, runtime.Options{
		SandboxDir: sandbox,
		MockResponses: map[string]string{
			"https://dyadic.app/notes": "immutable source document",
		},
	})
	if err != nil {
		t.Fatalf("v1 run failed: %v", err)
	}

	modV2 := mustCompile(t, srcV2)
	plan, err := Plan(modV1, traceV1, modV2, "pipe")
	if err != nil {
		t.Fatalf("Plan failed: %v", err)
	}

	// raw and clean should be preserved; fs.write should be blocked_effect.
	if plan.PreservedCount < 2 {
		t.Fatalf("expected raw and clean preserved, got preserved=%d (%+v)", plan.PreservedCount, plan.Nodes)
	}
	if plan.BlockedCount != 1 {
		t.Fatalf("expected 1 blocked_effect on modified fs.write, got %d (%+v)", plan.BlockedCount, plan.Nodes)
	}

	// Refuses blind replay unless approved.
	if _, err := Execute(context.Background(), modV2, "pipe", map[string]any{"url": "https://dyadic.app/notes"}, plan, runtime.Options{SandboxDir: sandbox}, false); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected blocked error when allowBlocked=false, got %v", err)
	}

	// Approving proceeds and reuses preserved nodes.
	resV2, err := Execute(context.Background(), modV2, "pipe", map[string]any{"url": "https://dyadic.app/notes"}, plan, runtime.Options{SandboxDir: sandbox}, true)
	if err != nil {
		t.Fatalf("approved replay Execute failed: %v", err)
	}
	if resV2.Nodes["raw"].Status != "reused" || resV2.Nodes["clean"].Status != "reused" {
		t.Fatalf("expected raw and clean reused, got raw=%s clean=%s", resV2.Nodes["raw"].Status, resV2.Nodes["clean"].Status)
	}
}
