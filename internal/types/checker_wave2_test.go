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
	mf, err := parser.ParseFile("test.dy", project.KindSource, src)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	return Check(nil, []*ast.ModuleFile{mf})
}

func checkMultiFiles(t *testing.T, srcs map[string]string) (*Program, error) {
	t.Helper()
	var files []*ast.ModuleFile
	for name, src := range srcs {
		kind := project.KindSource
		if strings.HasSuffix(name, ".dyt") {
			kind = project.KindTypes
		}
		mf, err := parser.ParseFile(name, kind, src)
		if err != nil {
			t.Fatalf("ParseFile(%s) failed: %v", name, err)
		}
		files = append(files, mf)
	}
	return Check(nil, files)
}

func TestCheckerEarlyReturnAndBranchConsistency(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{
			name: "early return mismatch",
			src: `module m
fn f(b: Bool) -> Int {
  if b {
    return "oops"
  }
  return 1
}`,
			want: "return type Str does not match enclosing function \"f\" return type Int",
		},
		{
			name: "if missing else used as value",
			src: `module m
fn f(b: Bool) -> Int {
  let x = if b { 1 }
  return x
}`,
			want: "if expression used as a value must have an else branch",
		},
		{
			name: "if else branch mismatch",
			src: `module m
fn f(b: Bool) -> Int {
  let x = if b { 1 } else { "two" }
  return 0
}`,
			want: "if branches have incompatible types",
		},
		{
			name: "match arm mismatch",
			src: `module m
fn f(n: Int) -> Int {
  let x = match n {
    1 => 10,
    _ => "ten"
  }
  return 0
}`,
			want: "match arm type Str is incompatible with previous arm type Int",
		},
		{
			name: "heterogeneous typed list",
			src: `module m
fn f() -> Int {
  let xs: List<Int> = [1, "bad"]
  return 0
}`,
			want: "list elements must have compatible types: expected Int, got Str",
		},
		{
			name: "heterogeneous typed map values",
			src: `module m
fn f() -> Int {
  let m: Map<Str, Int> = {"a": 1, "b": "two"}
  return 0
}`,
			want: "map values must have compatible types: expected Int, got Str",
		},
		{
			name: "unary minus string",
			src: `module m
fn f() -> Int {
  let x = -"nope"
  return 0
}`,
			want: "unary operator - requires Int or Float",
		},
		{
			name: "binary minus string",
			src: `module m
fn f() -> Int {
  let x = "a" - "b"
  return 0
}`,
			want: "operator - requires numeric operands",
		},
		{
			name: "modulo on floats",
			src: `module m
fn f() -> Int {
  return 1.5 % 2.0
}`,
			want: "operator % requires Int operands",
		},
		{
			name: "logical and on ints",
			src: `module m
fn f() -> Bool {
  return 1 && 2
}`,
			want: "logical operator && requires Bool operands",
		},
		{
			name: "ordered comparison incompatible",
			src: `module m
fn f() -> Bool {
  return "a" < 5
}`,
			want: "requires comparable ordered operands",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := checkSingleSource(t, tc.src)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got:\n%v", tc.want, err)
			}
		})
	}
}

func TestCheckerValidAdvancedFeatures(t *testing.T) {
	// Early return in else branch + diverging if/else + higher-order generic IsFunc + dynamic call + std.core intrinsics
	prog, err := checkMultiFiles(t, map[string]string{
		"mod_a.dy": `module alpha
pub type Config = { host: Str }
pub enum Status { Ok, Down }
pub fn make_ok() -> Status { return Status.Ok }`,
		"mod_b.dy": `module beta
pub type Config = { port: Int }
pub enum Status { Ok, Fail }
pub fn make_ok() -> Status { return Status.Ok }`,
		"main.dy": `module main
import std.core
import alpha
import beta

cap NetCap { effect net.read risk read }
cap ConCap { effect io.write risk safe }

type Handler = { cb: fn(Int) -> Int }

fn apply<T, U>(v: T, f: fn(T) -> U) -> U {
  return f(v)
}

fn make_adder(k: Int) -> fn(Int) -> Int {
  return (x: Int) => x + k
}

fx check_taint(url: Str) -> Str with [NetCap] {
  let raw = net.fetch(url)
  let out = match 1 {
    0 => "safe",
    _ => raw
  }
  return verify(out)
}

fx run_all(flag: Bool) -> Int with [ConCap] {
  let _ = core.console_print("len=" + core.to_str(core.str_len("abc")))
  let _ = core.contains_str("hello", "ell")
  let _ = core.json_encode_value(42)

  let c1 = alpha.Config { host: "localhost" }
  let c2 = beta.Config { port: 8080 }
  let s1 = match alpha.make_ok() {
    alpha.Status.Ok => 1,
    alpha.Status.Down => 0
  }
  let s2 = match beta.make_ok() {
    beta.Status.Ok => 2,
    beta.Status.Fail => 0
  }

  let inc = apply(10, (n: Int) => n + 1)
  let d1 = ((x: Int) => x * 2)(4)
  let d2 = make_adder(3)(5)
  let h = Handler { cb: (x: Int) => x + 9 }
  let d3 = h.cb(1)

  // Statement-only if without else is allowed
  if flag {
    core.console_print(c1.host)
  }

  // Diverging then branch lets if take else branch type
  let v = if !flag {
    return -1
  } else {
    c2.port
  }

  return s1 + s2 + inc + d1 + d2 + d3 + v
}
`,
	})
	if err != nil {
		t.Fatalf("unexpected type check error: %v", err)
	}
	if prog == nil || len(prog.Types) == 0 {
		t.Fatalf("expected checked program")
	}
}
