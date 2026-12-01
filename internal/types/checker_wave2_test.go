package types

import (
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
)

func checkSingleSource(t *testing.T, src string) (*Program, error) {
	t.Helper()
	mf, err := parser.ParseFile("main.dy", project.KindSource, src)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	ws := &project.Workspace{
		Files: []project.SourceFile{{RelPath: "main.dy", Kind: project.KindSource, Content: src}},
	}
	return Check(ws, []*ast.ModuleFile{mf})
}

func TestCheckerWave2ValidAndTaintPropagation(t *testing.T) {
	src := `module demo.types_wave2

type Point = {
  x: Int,
  y: Int,
}

pub fn valid_features(p: Point, xs: List<Int>, mp: Map<Str, Int>, s: Str, raw: Tainted<Str>, n: Int) -> Str {
  let msg: Str = "hi ${n + 1}"
  let tainted_msg: Tainted<Str> = "p=${raw}"
  let esc: Str = "\${raw}"
  let r1: List<Int> = 0..5
  let r2: List<Int> = 0..=5
  let b1: Bool = 3 in xs
  let b2: Bool = "k" in mp
  let b3: Bool = "sub" in s
  p.x += 2
  let lbl = match n {
    0 => "zero",
    v when v > 10 => "big:" + str(v),
    v => msg + esc + str(len(r1) + len(r2)) + str(b1 && b2 && b3) + verify(tainted_msg) + str(p.x),
  }
  lbl
}
`
	if _, err := checkSingleSource(t, src); err != nil {
		t.Fatalf("expected valid wave2 program to pass typecheck, got: %v", err)
	}
}

func TestCheckerWave2RejectsInvalidWave2Cases(t *testing.T) {
	cases := []struct {
		name    string
		src     string
		wantErr string
	}{
		{
			name: "interp_with_tainted_assigned_to_plain_str",
			src: `module demo.err1
pub fn f(t: Tainted<Str>) -> Str {
  let s: Str = "p=${t}"
  s
}
`,
			wantErr: "Tainted",
		},
		{
			name: "range_non_int_bounds",
			src: `module demo.err2
pub fn f() -> List<Int> {
  "a"..5
}
`,
			wantErr: "range",
		},
		{
			name: "in_mismatched_list_element",
			src: `module demo.err3
pub fn f(xs: List<Int>) -> Bool {
  "x" in xs
}
`,
			wantErr: "in",
		},
		{
			name: "field_assign_on_primitive",
			src: `module demo.err4
pub fn f(x: Int) -> Int {
  x.foo = 1
  x
}
`,
			wantErr: "cannot assign field",
		},
		{
			name: "match_non_bool_guard",
			src: `module demo.err5
pub fn f(n: Int) -> Str {
  match n {
    v when v => "a",
    _ => "b",
  }
}
`,
			wantErr: "Bool",
		},
		{
			name: "match_guarded_without_unguarded_fallback",
			src: `module demo.err6
pub fn f(n: Int) -> Str {
  match n {
    0 => "zero",
    v when v > 0 => "pos",
  }
}
`,
			wantErr: "fallback",
		},
		{
			name: "enum_match_guarded_missing_unguarded_variant",
			src: `module demo.err7
enum Color { Red, Blue }
pub fn f(c: Color, flag: Bool) -> Int {
  match c {
    Red when flag => 1,
    Blue => 2,
  }
}
`,
			wantErr: "non-exhaustive match",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := checkSingleSource(t, tc.src)
			if err == nil {
				t.Fatalf("expected typecheck error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("expected error mentioning %q, got: %v", tc.wantErr, err)
			}
		})
	}
}
