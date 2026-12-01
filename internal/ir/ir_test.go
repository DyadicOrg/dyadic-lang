package ir

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
)

func compileSample(t *testing.T, src string) *IRModule {
	t.Helper()
	mf, err := parser.ParseFile("sample.dy", project.KindSource, src)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	prog, err := types.Check(nil, []*ast.ModuleFile{mf})
	if err != nil {
		t.Fatalf("typecheck failed: %v", err)
	}
	mod, err := Compile(prog)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	return mod
}

func TestCompileWorkflowDAGAndContentHashes(t *testing.T) {
	src := `module demo.ir

pub cap WebRead {
  effect net.read
  hosts ["dyadic.app"]
  risk read
}

pub cap DiskWrite {
  effect fs.write
  paths ["out/**"]
  risk mutate
}

pub role reason {
  model: "dyadic/reason-v1"
}

pub speculatable fx fetch_doc(url: Str) -> Tainted<Str> with [WebRead] {
  net.fetch(url)
}

pub workflow research(a: Str, b: Str) -> Str
  with [WebRead, DiskWrite]
  within { calls: 8, nodes: 16, concurrency: 4 }
{
  agent Analyst using role.reason with [WebRead] {
    instructions: "Compare sources."
  }
  let p1 = fetch_doc(a) retry 1 backoff 100ms
  let p2 = fetch_doc(b)
  let clean1 = verify(p1) when len(p1) > 0
  let clean2 = verify(p2) when len(p2) > 0
  let summary = agent.run(Analyst, clean1 + "\n" + clean2)
  require approval("Write output") for DiskWrite
  fs.write("out/summary.txt", summary)
  return summary
}
`
	mod := compileSample(t, src)
	if mod.Schema != SchemaVersion {
		t.Fatalf("unexpected schema %q", mod.Schema)
	}
	if len(mod.Graphs) < 2 {
		t.Fatalf("expected graphs for fetch_doc and research, got %d", len(mod.Graphs))
	}

	var research IRGraph
	for _, g := range mod.Graphs {
		if g.Name == "research" {
			research = g
		}
	}
	if len(research.Nodes) != 7 {
		t.Fatalf("expected 7 nodes in research DAG, got %d", len(research.Nodes))
	}

	byID := map[string]IRNode{}
	for _, n := range research.Nodes {
		if n.ContentHash == "" {
			t.Fatalf("node %s missing content hash", n.ID)
		}
		byID[n.ID] = n
	}

	if !byID["p1"].Speculatable || byID["p1"].Op != "speculate_read" || !byID["p1"].TaintedOutput {
		t.Fatalf("unexpected p1 properties: %+v", byID["p1"])
	}
	if len(byID["p1"].DependsOn) != 0 || len(byID["p2"].DependsOn) != 0 {
		t.Fatalf("expected p1 and p2 to have zero deps for parallel execution, got %v %v", byID["p1"].DependsOn, byID["p2"].DependsOn)
	}
	if strings.Join(byID["summary"].DependsOn, ",") != "clean1,clean2" {
		t.Fatalf("unexpected summary dependencies: %v", byID["summary"].DependsOn)
	}

	dycPath := filepath.Join(t.TempDir(), "out.dyc")
	if err := WriteDYC(dycPath, mod); err != nil {
		t.Fatalf("WriteDYC: %v", err)
	}
	reloaded, err := ReadDYC(dycPath)
	if err != nil {
		t.Fatalf("ReadDYC: %v", err)
	}
	if reloaded.ReviewSHA256 != mod.ReviewSHA256 {
		t.Fatalf("review sha mismatch after reload: %s vs %s", reloaded.ReviewSHA256, mod.ReviewSHA256)
	}
}

func TestCompileEnforcesNodeBudget(t *testing.T) {
	src := `cap Console {
  effect io.write
  risk safe
}
workflow tight() -> Void with [Console] within { calls: 4, nodes: 1, concurrency: 1 } {
  let a = "one"
  io.print(a)
}
`
	mf, err := parser.ParseFile("tight.dy", project.KindSource, src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	prog, err := types.Check(nil, []*ast.ModuleFile{mf})
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if _, err := Compile(prog); err == nil || !strings.Contains(err.Error(), "exceeding budget limit") {
		t.Fatalf("expected budget limit error, got %v", err)
	}
}

func TestCompileCanonicalLoopNodeIndexSetAndDYCRoundTrip(t *testing.T) {
	src := `module demo.irloop

cap Shell {
  effect shell.exec
  commands ["go version"]
  risk mutate
}

fn bump_map(m: Map<Str, Int>) -> Int {
  m["score"] = 99
  m["score"]
}

workflow accumulate() -> Int with [Shell] {
  let total = 0
  let i = 0
  while i < 4 {
    i += 1
    if i == 2 {
      continue
    }
    total += i
  }
  return total
}
`
	mod := compileSample(t, src)
	if len(mod.Capabilities) != 1 || len(mod.Capabilities[0].Commands) != 1 || mod.Capabilities[0].Commands[0] != "go version" {
		t.Fatalf("expected IRCap.Commands preserved, got %+v", mod.Capabilities)
	}
	if len(mod.Graphs) != 1 {
		t.Fatalf("expected 1 workflow graph, got %d", len(mod.Graphs))
	}
	g := mod.Graphs[0]
	var sawLoop bool
	var sawFutureRet bool
	for _, n := range g.Nodes {
		if n.Op == "loop" {
			sawLoop = true
			if len(n.LoopInit) == 0 || len(n.LoopOut) == 0 || len(n.Body) == 0 {
				t.Fatalf("expected canonical loop node fields populated: %+v", n)
			}
		}
		if n.Op == "return" && len(n.Inputs) == 1 && n.Inputs[0].Kind == "future" && n.Inputs[0].Future != nil {
			if n.Inputs[0].Future.Field == "total" {
				sawFutureRet = true
			}
		}
	}
	if !sawLoop || !sawFutureRet {
		t.Fatalf("expected loop node (%v) and downstream FutureRef.Field (%v), nodes=%+v", sawLoop, sawFutureRet, g.Nodes)
	}

	dycPath := filepath.Join(t.TempDir(), "loop.dyc")
	if err := WriteDYC(dycPath, mod); err != nil {
		t.Fatalf("WriteDYC: %v", err)
	}
	reloaded, err := ReadDYC(dycPath)
	if err != nil {
		t.Fatalf("ReadDYC: %v", err)
	}
	for _, n := range reloaded.Graphs[0].Nodes {
		if n.Op == "loop" {
			if v, ok := n.LoopInit["i"]; ok && v.Kind == "lit" {
				if _, isInt64 := v.Value.(int64); !isInt64 {
					t.Fatalf("expected LoopInit int literal normalized to int64 on ReadDYC, got %T", v.Value)
				}
			}
		}
	}
}
