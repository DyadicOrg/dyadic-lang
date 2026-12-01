package wasm

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
)

func TestWasmWave2GenericsTryStrCmpAndStructuralEnumEq(t *testing.T) {
	src := `module wasm.wave2

enum Option<T> {
  Some(T),
  None,
}

enum Color {
  Red,
  Green,
  Blue,
}

enum Outcome {
  Ok(Str),
  Fail(Int),
}

pub fn list_float_ops() -> Float {
  let xs: List<Float> = [1.5, 2.25, 3.5]
  let acc = 0.0
  for v in xs {
    acc = acc + v
  }
  return acc + xs[1]
}

pub fn list_str_ops() -> Int {
  let words: List<Str> = ["alpha", "beta", "gamma"]
  let total = 0
  for w in words {
    total = total + str_len(w)
  }
  return total + str_len(words[1])
}

pub fn try_float_ok(flag: Bool) -> Option<Float> {
  let src = if flag { Option.Some(6.25) } else { Option.None }
  let v = src?
  return Option.Some(v * 2.0)
}

pub fn call_try_float(flag: Bool) -> Float {
  return match try_float_ok(flag) {
    Some(x) => x,
    None => -1.0,
  }
}

pub fn try_str_ok(flag: Bool) -> Option<Str> {
  let src = if flag { Option.Some("hi") } else { Option.None }
  let s = src?
  return Option.Some(concat(s, "!"))
}

pub fn call_try_str_eq() -> Int {
  let a = try_str_ok(true)
  let b = Option.Some("hi!")
  let c = try_str_ok(false)
  let score = 0
  if a == b { score = score + 1 }
  if a != c { score = score + 2 }
  return score
}

pub fn str_ordering_and_builtins() -> Int {
  let score = 0
  if "apple" < "banana" { score = score + 1 }
  if "apple" <= "apple" { score = score + 2 }
  if "zeta" > "alpha" { score = score + 4 }
  if "z" >= "z" { score = score + 8 }
  if contains_str("dyadic-wasm", "wasm") { score = score + 16 }
  if str_len(to_str(1234)) == 4 { score = score + 32 }
  return score
}

pub fn enum_equality() -> Int {
  let c1 = Color.Red
  let c2 = Color.Red
  let c3 = Color.Blue
  let o1 = Outcome.Ok("done")
  let o2 = Outcome.Ok("done")
  let o3 = Outcome.Ok("other")
  let o4 = Outcome.Fail(5)
  let score = 0
  if c1 == c2 { score = score + 1 }
  if c1 != c3 { score = score + 2 }
  if o1 == o2 { score = score + 4 }
  if o1 != o3 { score = score + 8 }
  if o1 != o4 { score = score + 16 }
  return score
}

pub fn match_float(x: Float) -> Int {
  return match x {
    1.5 => 10,
    -2.5 => 20,
    _ => 0,
  }
}
`
	mf, err := parser.ParseFile("wasm_wave2.dy", project.KindSource, src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	prog, err := types.Check(nil, []*ast.ModuleFile{mf})
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	mod, err := ir.Compile(prog)
	if err != nil {
		t.Fatalf("compile IR: %v", err)
	}
	wasmBytes, _, err := Compile(mod)
	if err != nil {
		t.Fatalf("compile wasm: %v", err)
	}

	nodeExe, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not present on PATH to instantiate .wasm binary")
	}
	wasmPath := filepath.Join(t.TempDir(), "wave2.wasm")
	if err := os.WriteFile(wasmPath, wasmBytes, 0o644); err != nil {
		t.Fatalf("write wasm: %v", err)
	}

	script := `const fs = require("fs");
(async () => {
  const bytes = fs.readFileSync(process.argv[1]);
  const { instance } = await WebAssembly.instantiate(bytes);
  const e = instance.exports;
  console.log(JSON.stringify({
    fops: e.list_float_ops(),
    sops: e.list_str_ops().toString(),
    tf_true: e.call_try_float(1n),
    tf_false: e.call_try_float(0n),
    ts_eq: e.call_try_str_eq().toString(),
    sord: e.str_ordering_and_builtins().toString(),
    eeq: e.enum_equality().toString(),
    mf1: e.match_float(1.5).toString(),
    mf2: e.match_float(-2.5).toString(),
    mf3: e.match_float(9.0).toString(),
  }));
})();`

	cmd := exec.Command(nodeExe, "-e", script, wasmPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node WebAssembly execution failed: %v\n%s", err, string(out))
	}
	got := string(out)
	for _, want := range []string{
		`"fops":9.5`,
		`"sops":"18"`,
		`"tf_true":12.5`,
		`"tf_false":-1`,
		`"ts_eq":"3"`,
		`"sord":"63"`,
		`"eeq":"31"`,
		`"mf1":"10"`,
		`"mf2":"20"`,
		`"mf3":"0"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected wasm output to contain %s, got:\n%s", want, got)
		}
	}
}
