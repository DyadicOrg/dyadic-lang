package types

import (
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
)

func parseTestFiles(t *testing.T, specs []struct {
	name string
	kind project.FileKind
	src  string
}) []*ast.ModuleFile {
	t.Helper()
	files := make([]*ast.ModuleFile, 0, len(specs))
	for _, s := range specs {
		mf, err := parser.ParseFile(s.name, s.kind, s.src)
		if err != nil {
			t.Fatalf("parse %s failed: %v", s.name, err)
		}
		files = append(files, mf)
	}
	return files
}

func TestTypeCheckerValidProgram(t *testing.T) {
	files := parseTestFiles(t, []struct {
		name string
		kind project.FileKind
		src  string
	}{
		{
			name: "contracts.dyt",
			kind: project.KindTypes,
			src: `module demo.contracts
pub type Report = {
  url: Str,
  summary: Str,
}
pub cap WebRead {
  effect net.read
  hosts ["dyadic.app"]
  risk read
}
pub cap WorkspaceWrite {
  effect fs.write
  paths ["reports/**"]
  risk mutate
}
pub role reason {
  model: "dyadic/reason-v1"
}
`,
		},
		{
			name: "runtime.dys",
			kind: project.KindSystem,
			src: `system demo.runtime
mode enforce
audit write_ahead
allow WebRead
ask WorkspaceWrite
`,
		},
		{
			name: "main.dyw",
			kind: project.KindWorkflow,
			src: `module demo.main

pub speculatable fx web_fetch(url: Str) -> Tainted<Str> with [WebRead] {
  net.fetch(url)
}

fn label(url: Str) -> Str {
  "source=" + url
}

pub workflow audit(url: Str) -> Report with [WebRead, WorkspaceWrite] {
  agent Analyst using role.reason with [WebRead] {
    instructions: "Summarize cleanly."
  }
  let raw = web_fetch(url) retry 2 backoff 500ms timeout 5s
  let clean = verify(raw) when len(raw) > 0
  let note = agent.run(Analyst, clean)
  require approval("Write audit report") for WorkspaceWrite
  fs.write("reports/out.txt", label(url) + "\n" + note)
  Report { url: url, summary: note }
}
`,
		},
	})

	prog, err := Check(nil, files)
	if err != nil {
		t.Fatalf("expected valid program, got %v", err)
	}
	if prog.SystemMode != "enforce" || prog.SystemAudit != "write_ahead" {
		t.Fatalf("unexpected system config: mode=%s audit=%s", prog.SystemMode, prog.SystemAudit)
	}
}

func TestTypeCheckerRejectsUnsafePrograms(t *testing.T) {
	cases := []struct {
		name    string
		src     string
		wantSub string
	}{
		{
			name: "pure_fn_calls_effect",
			src: `cap Console {
  effect io.write
  risk safe
}
fn bad() -> Void {
  io.print("hi")
}
`,
			wantSub: "pure fn",
		},
		{
			name: "speculatable_uses_mutate_cap",
			src: `cap Disk {
  effect fs.write
  risk mutate
}
speculatable fx bad(p: Str) -> Void with [Disk] {
  fs.write(p, "x")
}
`,
			wantSub: "non-read capability",
		},
		{
			name: "tainted_passed_without_verify",
			src: `cap WebRead {
  effect net.read
  risk read
}
cap Disk {
  effect fs.write
  risk mutate
}
workflow bad(url: Str) -> Void with [WebRead, Disk] {
  let raw = net.fetch(url)
  fs.write("out.txt", raw)
}
`,
			wantSub: "tainted value",
		},
		{
			name: "agent_exceeds_caller_caps",
			src: `cap WebRead {
  effect net.read
  risk read
}
cap DangerShell {
  effect shell.exec
  risk danger
}
role r {
  model: "dyadic/reason-v1"
}
workflow bad() -> Str with [WebRead] {
  agent Esc using role.r with [DangerShell] {
    instructions: "No."
  }
  agent.run(Esc, "hi")
}
`,
			wantSub: "not granted",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := parseTestFiles(t, []struct {
				name string
				kind project.FileKind
				src  string
			}{{name: tc.name + ".dy", kind: project.KindSource, src: tc.src}})

			_, err := Check(nil, files)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}
