package runtime

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
)

func compileRuntimeIR(t *testing.T, src string) *ir.IRModule {
	t.Helper()
	mf, err := parser.ParseFile("rt_wave2.dy", project.KindSource, src)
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

func TestRuntimeLoopControlFlowDynamicCallsAndStdCore(t *testing.T) {
	src := `module rt_wave2

cap ConCap {
  effect io.write
  risk safe
}

type Holder = {
  cb: fn(Int) -> Int
}

fn make_adder(k: Int) -> fn(Int) -> Int {
  return (x: Int) => x + k
}

pub fn loop_control_for() -> Int {
  let sum = 0
  for i in range(0, 10) {
    if i == 2 {
      continue
    }
    if i == 5 {
      break
    }
    sum = sum + i
  }
  return sum
}

pub fn loop_early_return_in_match(target: Int) -> Int {
  for i in [1, 2, 3, 4] {
    match i {
      3 => { return 300 },
      _ => { target = target + i }
    }
  }
  return target
}

pub fn while_control() -> Int {
  let i = 0
  let sum = 0
  while i < 10 {
    i = i + 1
    if i % 2 == 1 {
      continue
    }
    if i > 6 {
      break
    }
    sum = sum + i
  }
  return sum
}

pub fn dynamic_calls_and_core_pure() -> Str {
  let d1 = ((x: Int) => x + 1)(5)
  let d2 = make_adder(10)(4)
  let h = Holder { cb: (x: Int) => x * 3 }
  let d3 = h.cb(2)
  let n = str_len("abc")
  let has = contains_str("dyadic", "adi")
  let js = json_encode_value({"ok": has, "n": n})
  return to_str(d1 + d2 + d3) + ":" + js
}

workflow gated(do_approve: Bool) -> Str with [ConCap] {
  if do_approve {
    require approval("allow print") for ConCap
  }
  console_print("hello_core")
  let p = dynamic_calls_and_core_pure()
  return p
}
`
	mod := compileRuntimeIR(t, src)

	for _, tc := range []struct {
		fn   string
		want any
	}{
		{"loop_control_for", int64(0 + 1 + 3 + 4)},
		{"loop_early_return_in_match", int64(300)},
		{"while_control", int64(2 + 4 + 6)},
		{"dynamic_calls_and_core_pure", `26:{"n":3,"ok":true}`},
	} {
		var params map[string]any
		if tc.fn == "loop_early_return_in_match" {
			params = map[string]any{"target": int64(0)}
		}
		res, err := Run(context.Background(), mod, tc.fn, params, Options{})
		if err != nil {
			t.Fatalf("%s failed: %v", tc.fn, err)
		}
		if res.Output != tc.want {
			t.Fatalf("%s output = %#v, want %#v", tc.fn, res.Output, tc.want)
		}
	}

	// Test conditional require_approval inside if branch: denied vs granted
	denied := false
	var stdoutDenied bytes.Buffer
	_, err := Run(context.Background(), mod, "gated", map[string]any{"do_approve": true}, Options{
		Stdout: &stdoutDenied,
		ApprovalFunc: func(capName, reason string) bool {
			denied = true
			return false
		},
	})
	if err == nil || !denied {
		t.Fatalf("expected approval denial error inside if branch, got err=%v denied=%v", err, denied)
	}

	var stdoutOK bytes.Buffer
	resOK, err := Run(context.Background(), mod, "gated", map[string]any{"do_approve": true}, Options{
		Stdout: &stdoutOK,
		ApprovalFunc: func(capName, reason string) bool {
			return capName == "ConCap"
		},
	})
	if err != nil {
		t.Fatalf("gated approved failed: %v", err)
	}
	if !strings.Contains(stdoutOK.String(), "hello_core") {
		t.Fatalf("expected console_print output hello_core, got %q", stdoutOK.String())
	}
	if resOK.Output != `26:{"n":3,"ok":true}` {
		t.Fatalf("unexpected gated output: %#v", resOK.Output)
	}
}
