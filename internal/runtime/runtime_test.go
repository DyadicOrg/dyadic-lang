package runtime

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/blackbox"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
)

func compileProgram(t *testing.T, src string) *ir.IRModule {
	t.Helper()
	mf, err := parser.ParseFile("program.dy", project.KindSource, src)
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

func TestWorkflowExecutionApprovalMemoryAndBlackBox(t *testing.T) {
	src := `module demo.exec

cap WebRead {
  effect net.read
  hosts ["dyadic.app"]
  risk read
}

cap DiskWrite {
  effect fs.write
  paths ["reports/**"]
  risk mutate
}

cap MemWrite {
  effect memory.write
  risk mutate
}

cap MemRead {
  effect memory.read
  risk read
}

cap Console {
  effect io.write
  risk safe
}

role analyst {
  model: "dyadic/reason-v1"
}

type AuditOut = {
  summary: Str,
  cached: Str,
}

workflow inspect_docs(url: Str) -> AuditOut
  with [WebRead, DiskWrite, MemWrite, MemRead, Console]
  within { calls: 12, nodes: 24, concurrency: 4, cost: 0.50 USD, wall: 10s }
{
  agent Reviewer using role.analyst with [WebRead] {
    instructions: "Summarize cleanly."
  }
  let raw = net.fetch(url)
  let clean = verify(raw) when len(raw) > 0
  let summary = agent.run(Reviewer, clean)
  require approval("Persist report and memory") for DiskWrite
  fs.write("reports/summary.txt", summary)
  memory.write(project, "last_summary", summary)
  let cached = memory.read(project, "last_summary")
  io.print("done")
  AuditOut { summary: summary, cached: cached }
}
`
	mod := compileProgram(t, src)
	sandbox := t.TempDir()
	memFile := filepath.Join(t.TempDir(), "memory.json")

	// Without approval -> approval gate stops workflow before DiskWrite runs.
	var outBuf bytes.Buffer
	_, err := Run(context.Background(), mod, "inspect_docs", map[string]any{
		"url": "https://dyadic.app/spec",
	}, Options{
		SandboxDir: sandbox,
		MemoryPath: memFile,
		Stdout:     &outBuf,
	})
	if err == nil || !strings.Contains(err.Error(), "approval required") {
		t.Fatalf("expected approval required failure, got %v", err)
	}

	// With approval -> completes cleanly, writes sandboxed file, persists memory, seals Black Box bundle.
	outBuf.Reset()
	res, err := Run(context.Background(), mod, "inspect_docs", map[string]any{
		"url": "https://dyadic.app/spec",
	}, Options{
		SandboxDir:  sandbox,
		MemoryPath:  memFile,
		Stdout:      &outBuf,
		AutoApprove: true,
		MockResponses: map[string]string{
			"https://dyadic.app/spec": "Dyadic POG spec defines futures and leases.",
		},
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if res.Status != "completed" {
		t.Fatalf("expected completed status, got %s", res.Status)
	}
	if strings.TrimSpace(outBuf.String()) != "done" {
		t.Fatalf("expected console output done, got %q", outBuf.String())
	}
	for _, l := range res.Leases {
		if !l.Used {
			t.Fatalf("expected lease %s to be marked used", l.ID)
		}
	}
	if res.Bundle == nil {
		t.Fatal("expected blackbox bundle in execution result")
	}
	if err := blackbox.VerifyBundle(res.Bundle); err != nil {
		t.Fatalf("VerifyBundle on execution output failed: %v", err)
	}
	if len(res.Memory) != 1 || res.Memory[0].Key != "last_summary" {
		t.Fatalf("expected persisted memory entry, got %+v", res.Memory)
	}
}

func TestRuntimeSecurityBoundariesAndConflictPreservation(t *testing.T) {
	src := `module demo.guard

cap WebRead {
  effect net.read
  hosts ["dyadic.app"]
  risk read
}

cap DiskWrite {
  effect fs.write
  paths ["reports/**"]
  risk mutate
}

workflow blocked_host() -> Tainted<Str> with [WebRead] {
  net.fetch("https://untrusted.example/secret")
}

workflow blocked_path() -> Void with [DiskWrite] {
  fs.write("../escape.txt", "bad")
}

workflow compare_sources() -> Str with [WebRead] {
  let a = verify(net.fetch("https://dyadic.app/a"))
  let b = verify(net.fetch("https://dyadic.app/b"))
  a + " | " + b
}
`
	mod := compileProgram(t, src)
	sandbox := t.TempDir()

	if _, err := Run(context.Background(), mod, "blocked_host", nil, Options{SandboxDir: sandbox}); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("expected host allowlist error, got %v", err)
	}
	if _, err := Run(context.Background(), mod, "blocked_path", nil, Options{SandboxDir: sandbox}); err == nil || !strings.Contains(err.Error(), "path escape") {
		t.Fatalf("expected path escape error, got %v", err)
	}

	// Verify divergent verify findings stay traceable.
	res, err := Run(context.Background(), mod, "compare_sources", nil, Options{
		SandboxDir: sandbox,
		MockResponses: map[string]string{
			"https://dyadic.app/a": "claim A",
			"https://dyadic.app/b": "claim B",
		},
	})
	if err != nil {
		t.Fatalf("compare_sources failed: %v", err)
	}
	if len(res.Evidence.Findings) < 2 {
		t.Fatalf("expected >= 2 evidence findings, got %d", len(res.Evidence.Findings))
	}
}
