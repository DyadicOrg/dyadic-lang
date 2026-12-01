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

func TestRuntimeParallelConcurrencyFallbackFreeOnlyAndModes(t *testing.T) {
	// High-concurrency parallel wave execution + nested verify(net.fetch) stress check for -race.
	parallelSrc := `module demo.race

cap WebRead {
  effect net.read
  hosts ["dyadic.app"]
  risk read
}

workflow fanout() -> Str with [WebRead] within { calls: 32, nodes: 32, concurrency: 8 } {
  let a = verify(net.fetch("https://dyadic.app/1"))
  let b = verify(net.fetch("https://dyadic.app/2"))
  let c = verify(net.fetch("https://dyadic.app/3"))
  let d = verify(net.fetch("https://dyadic.app/4"))
  let e = verify(net.fetch("https://dyadic.app/5"))
  let f = verify(net.fetch("https://dyadic.app/6"))
  a + "|" + b + "|" + c + "|" + d + "|" + e + "|" + f
}
`
	modPar := compileProgram(t, parallelSrc)
	resPar, err := Run(context.Background(), modPar, "fanout", nil, Options{SandboxDir: t.TempDir()})
	if err != nil {
		t.Fatalf("parallel fanout failed: %v", err)
	}
	if len(resPar.Leases) != 6 {
		t.Fatalf("expected 6 single-use leases, got %d", len(resPar.Leases))
	}

	// Fallback model routing + Black Box agent.fallback event check
	fbSrc := `module demo.fallback

cap WebRead {
  effect net.read
  risk read
}

role primary_with_fb {
  model: "paid/primary-fail"
  fallback: ["free/backup:free"]
  free_only: false
}

role strict_free {
  model: "paid/only"
  free_only: true
}

workflow run_fb() -> Str with [WebRead] {
  agent A using role.primary_with_fb with [WebRead] { instructions: "Help" }
  agent.run(A, "hello")
}

workflow fail_free_only() -> Str with [WebRead] {
  agent B using role.strict_free with [WebRead] { instructions: "Strict" }
  agent.run(B, "hello")
}
`
	modFB := compileProgram(t, fbSrc)
	var calledModels []string
	resFB, err := Run(context.Background(), modFB, "run_fb", nil, Options{
		SandboxDir: t.TempDir(),
		AgentFunc: func(ctx context.Context, role ir.IRRole, agent ir.IRAgent, input string) (string, error) {
			calledModels = append(calledModels, role.Model)
			if role.Model == "paid/primary-fail" {
				return "", context.DeadlineExceeded
			}
			return "recovered via " + role.Model, nil
		},
	})
	if err != nil || resFB.Output != "recovered via free/backup:free" {
		t.Fatalf("expected fallback recovery, got (%v, %v)", resFB.Output, err)
	}
	if strings.Join(calledModels, ",") != "paid/primary-fail,free/backup:free" {
		t.Fatalf("unexpected model call order: %v", calledModels)
	}

	if _, err := Run(context.Background(), modFB, "fail_free_only", nil, Options{SandboxDir: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "free_only") {
		t.Fatalf("expected free_only violation error, got %v", err)
	}
}

func TestWorkspacePatchReadLinesAndDurableIdempotency(t *testing.T) {
	src := `module demo.workspace

cap DiskRead {
  effect fs.read
  paths ["notes/**"]
  risk read
}

cap DiskWrite {
  effect fs.write
  paths ["notes/**"]
  risk mutate
}

workflow edit_note() -> Str with [DiskRead, DiskWrite] {
  fs.write("notes/plan.md", "alpha\nbeta\ngamma\n")
  let digest = workspace.patch("notes/plan.md", "beta", "BETA_PATCHED")
  let lines = workspace.read_lines("notes/plan.md")
  lines[1] + ":" + slice(digest, 0, 8)
}
`
	mod := compileProgram(t, src)
	sandbox := t.TempDir()
	res, err := Run(context.Background(), mod, "edit_note", nil, Options{
		SandboxDir:  sandbox,
		AutoApprove: true,
	})
	if err != nil {
		t.Fatalf("workspace patch workflow failed: %v", err)
	}
	outStr, _ := res.Output.(string)
	if !strings.HasPrefix(outStr, "BETA_PATCHED:") {
		t.Fatalf("expected patched line prefix BETA_PATCHED:, got %q", outStr)
	}

	var sawPatched bool
	for _, ev := range res.Bundle.Events {
		if strings.Contains(ev.Canonical, "workspace.patched") {
			sawPatched = true
			break
		}
	}
	if !sawPatched {
		t.Fatalf("expected workspace.patched Black Box event")
	}

	// Ambiguous or missing snippets must fail without corrupting file
	badSrc := `module demo.badpatch
cap DiskWrite {
  effect fs.write
  paths ["notes/**"]
  risk mutate
}
workflow dup_patch() -> Str with [DiskWrite] {
  fs.write("notes/dup.txt", "same\nsame\n")
  workspace.patch("notes/dup.txt", "same", "changed")
}
`
	if _, err := Run(context.Background(), compileProgram(t, badSrc), "dup_patch", nil, Options{
		SandboxDir:  sandbox,
		AutoApprove: true,
	}); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous patch error, got %v", err)
	}

	// Durable idempotency ledger skips re-executing already-committed nodes for same key
	idemSrc := `module demo.idem
cap WebRead {
  effect net.read
  risk read
}
role r {
  model: "dyadic/reason-v1"
}
workflow step() -> Str with [WebRead] {
  agent Worker using role.r with [WebRead] { instructions: "Compute once." }
  agent.run(Worker, "payload")
}
`
	idemMod := compileProgram(t, idemSrc)
	ledgerPath := filepath.Join(t.TempDir(), "idempotency.json")
	calls := 0
	runOpts := func(key string) Options {
		return Options{
			SandboxDir:     sandbox,
			LedgerPath:     ledgerPath,
			IdempotencyKey: key,
			AgentFunc: func(ctx context.Context, role ir.IRRole, agent ir.IRAgent, input string) (string, error) {
				calls++
				return "computed-" + string(rune('0'+calls)), nil
			},
		}
	}

	first, err := Run(context.Background(), idemMod, "step", nil, runOpts("cursor-1"))
	if err != nil {
		t.Fatalf("first idempotent run failed: %v", err)
	}
	second, err := Run(context.Background(), idemMod, "step", nil, runOpts("cursor-1"))
	if err != nil {
		t.Fatalf("second idempotent run failed: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected agent.run to execute once with durable idempotency, ran %d times", calls)
	}
	if second.Output != first.Output {
		t.Fatalf("expected idempotent output %v == %v", second.Output, first.Output)
	}
	var sawHit bool
	for _, ev := range second.Bundle.Events {
		if strings.Contains(ev.Canonical, "node.idempotent_hit") {
			sawHit = true
			break
		}
	}
	if !sawHit {
		t.Fatalf("expected node.idempotent_hit Black Box event on replay")
	}

	third, err := Run(context.Background(), idemMod, "step", nil, runOpts("cursor-2"))
	if err != nil {
		t.Fatalf("fresh key run failed: %v", err)
	}
	if calls != 2 || third.Output == first.Output {
		t.Fatalf("expected new idempotency key to re-execute cleanly, calls=%d out=%v", calls, third.Output)
	}
}

func TestWorkflowLoopStateFsAndShellAllowlist(t *testing.T) {
	sandbox := t.TempDir()
	src := `module demo.loopshell

cap Disk {
  effect fs.write
  paths ["data/**"]
  risk mutate
}

cap DiskRead {
  effect fs.read
  paths ["**"]
  risk read
}

cap Shell {
  effect shell.exec
  commands ["go version"]
  risk danger
}

workflow loop_state() -> Int {
  let total = 0
  let i = 0
  while i < 6 {
    i += 1
    if i == 3 {
      continue
    }
    if i == 5 {
      break
    }
    total += i
  }
  for x in [10, 20] {
    total += x
  }
  return total
}

workflow disk_ops() -> Int with [Disk, DiskRead] {
  let before = fs.exists("data/a.txt")
  fs.write("data/a.txt", "hello")
  let after = fs.exists("data/a.txt")
  let entries = fs.list("data")
  if !before && after && len(entries) == 1 {
    len(entries)
  } else {
    0
  }
}

workflow shell_run() -> Str with [Shell] {
  shell.exec("go version")
}

workflow shell_blocked() -> Str with [Shell] {
  shell.exec("git status")
}
`
	mod := compileProgram(t, src)

	loopRes, err := Run(context.Background(), mod, "loop_state", nil, Options{SandboxDir: sandbox})
	if err != nil {
		t.Fatalf("loop_state failed: %v", err)
	}
	// 1 + 2 + (skip 3) + 4 + (stop at 5) + 10 + 20 = 37
	if loopRes.Output != int64(37) {
		t.Fatalf("expected loop_state output 37, got %v (%T)", loopRes.Output, loopRes.Output)
	}

	diskRes, err := Run(context.Background(), mod, "disk_ops", nil, Options{SandboxDir: sandbox, AutoApprove: true})
	if err != nil {
		t.Fatalf("disk_ops failed: %v", err)
	}
	if diskRes.Output != int64(1) {
		t.Fatalf("expected disk_ops output 1, got %v", diskRes.Output)
	}

	// Shell without AllowShell fails cleanly
	if _, err := Run(context.Background(), mod, "shell_run", nil, Options{SandboxDir: sandbox, AutoApprove: true}); err == nil || !strings.Contains(err.Error(), "AllowShell") {
		t.Fatalf("expected AllowShell error, got %v", err)
	}

	// Shell outside cap.Commands allowlist fails cleanly even when AllowShell is true
	if _, err := Run(context.Background(), mod, "shell_blocked", nil, Options{SandboxDir: sandbox, AutoApprove: true, AllowShell: true}); err == nil || !strings.Contains(err.Error(), "allowlist") {
		t.Fatalf("expected command allowlist denial, got %v", err)
	}

	// Allowed cross-platform command executes when AllowShell + AutoApprove
	shellRes, err := Run(context.Background(), mod, "shell_run", nil, Options{SandboxDir: sandbox, AutoApprove: true, AllowShell: true})
	if err != nil {
		t.Fatalf("shell_run failed: %v", err)
	}
	outStr, ok := shellRes.Output.(string)
	if !ok || !strings.Contains(outStr, "go version") {
		t.Fatalf("expected go version output, got %v", shellRes.Output)
	}

	// Cross-platform slash glob parity checks
	if !matchPathGlob("**", "data/nested/a.txt") || !matchPathGlob("data/**", "data") || !matchPathGlob("data/**", "data/a.txt") || !matchPathGlob("notes/*", "notes/a.txt") || matchPathGlob("notes/*", "notes/sub/a.txt") || !matchPathGlob("src/**/file.dy", "src/a/b/file.dy") {
		t.Fatalf("unexpected matchPathGlob cross-platform behavior")
	}
}
