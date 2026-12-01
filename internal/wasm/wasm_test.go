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

func TestWasmCodegenAndExecution(t *testing.T) {
	src := `module math.wasm

pub fn fib(n: Int) -> Int {
  if n <= 1 {
    n
  } else {
    fib(n - 1) + fib(n - 2)
  }
}

pub fn gcd(a: Int, b: Int) -> Int {
  if b == 0 {
    a
  } else {
    gcd(b, a % b)
  }
}
`
	mf, err := parser.ParseFile("math.dy", project.KindSource, src)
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
	wasmBytes, exports, err := Compile(mod)
	if err != nil {
		t.Fatalf("compile wasm: %v", err)
	}
	if len(wasmBytes) < 16 || string(wasmBytes[:4]) != "\x00asm" {
		t.Fatalf("invalid wasm binary header: %x", wasmBytes[:4])
	}
	if strings.Join(exports, ",") != "fib,gcd" {
		t.Fatalf("unexpected exports: %v", exports)
	}

	nodeExe, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not present on PATH to instantiate .wasm binary")
	}
	wasmPath := filepath.Join(t.TempDir(), "math.wasm")
	if err := os.WriteFile(wasmPath, wasmBytes, 0o644); err != nil {
		t.Fatalf("write wasm: %v", err)
	}

	script := `const fs = require("fs");
(async () => {
  const bytes = fs.readFileSync(process.argv[1]);
  const { instance } = await WebAssembly.instantiate(bytes);
  const f = instance.exports.fib(10n);
  const g = instance.exports.gcd(48n, 18n);
  console.log(JSON.stringify({ fib10: f.toString(), gcd: g.toString() }));
})();`

	cmd := exec.Command(nodeExe, "-e", script, wasmPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node WebAssembly execution failed: %v\n%s", err, string(out))
	}
	if !strings.Contains(string(out), `"fib10":"55"`) || !strings.Contains(string(out), `"gcd":"6"`) {
		t.Fatalf("unexpected wasm runtime output: %s", string(out))
	}
}

func TestWasmLoopsFloatsAndLinearMemoryStrings(t *testing.T) {
	src := `module wasm.full

pub fn sum_evens(limit: Int) -> Int {
  let acc = 0
  for i in range(0, limit) {
    if i % 2 == 0 {
      acc = acc + i
    }
  }
  acc
}

pub fn indexed_sum() -> Int {
  let total = 0
  for idx, val in [10, 20, 30] {
    total = total + idx * 100 + val
  }
  total
}

pub fn lerp(a: Float, b: Float, t: Float) -> Float {
  a + (b - a) * t
}

pub fn circle_area(r: Float) -> Float {
  3.141592653589793 * r * r
}

pub fn is_close(a: Float, b: Float) -> Bool {
  let d = a - b
  if d < 0.0 {
    -d < 0.001
  } else {
    d < 0.001
  }
}

pub fn greet(name: Str) -> Str {
  "Hello, " + name + "!"
}

pub fn greet_len(name: Str) -> Int {
  len(greet(name))
}

pub fn is_alice(name: Str) -> Bool {
  greet(name) == "Hello, Alice!"
}
`
	mf, err := parser.ParseFile("full.dy", project.KindSource, src)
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
	wasmBytes, exports, err := Compile(mod)
	if err != nil {
		t.Fatalf("compile wasm: %v", err)
	}
	if len(exports) != 8 {
		t.Fatalf("expected 8 wasm exports, got %v", exports)
	}

	nodeExe, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not present on PATH to instantiate .wasm binary")
	}
	wasmPath := filepath.Join(t.TempDir(), "full.wasm")
	if err := os.WriteFile(wasmPath, wasmBytes, 0o644); err != nil {
		t.Fatalf("write wasm: %v", err)
	}

	script := `const fs = require("fs");
(async () => {
  const bytes = fs.readFileSync(process.argv[1]);
  const { instance } = await WebAssembly.instantiate(bytes);
  const mem = new Uint8Array(instance.exports.memory.buffer);
  const dec = new TextDecoder();
  const enc = new TextEncoder();

  function writeStr(offset, text) {
    const raw = enc.encode(text);
    mem.set(raw, offset);
    return (BigInt(offset) << 32n) | BigInt(raw.length);
  }
  function readStr(fat) {
    const u = BigInt.asUintN(64, fat);
    const ptr = Number(u >> 32n);
    const len = Number(u & 0xffffffffn);
    return dec.decode(new Uint8Array(instance.exports.memory.buffer, ptr, len));
  }

  const alice = writeStr(0x20000, "Alice");
  const bob = writeStr(0x21000, "Bob");
  const greeting = readStr(instance.exports.greet(alice));
  const greetingLen = instance.exports.greet_len(alice);
  const aliceEq = instance.exports.is_alice(alice);
  const bobEq = instance.exports.is_alice(bob);

  const evens = instance.exports.sum_evens(10n);
  const idxSum = instance.exports.indexed_sum();
  const lerped = instance.exports.lerp(10.0, 20.0, 0.25);
  const area = instance.exports.circle_area(2.0);
  const close = instance.exports.is_close(area, 12.56637);

  console.log(JSON.stringify({
    evens: evens.toString(),
    idxSum: idxSum.toString(),
    lerped,
    close: close.toString(),
    greeting,
    greetingLen: greetingLen.toString(),
    aliceEq: aliceEq.toString(),
    bobEq: bobEq.toString(),
  }));
})();`

	cmd := exec.Command(nodeExe, "-e", script, wasmPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node full wasm execution failed: %v\n%s", err, string(out))
	}
	res := string(out)
	for _, want := range []string{
		`"evens":"20"`,
		`"idxSum":"360"`,
		`"lerped":12.5`,
		`"close":"1"`,
		`"greeting":"Hello, Alice!"`,
		`"greetingLen":"13"`,
		`"aliceEq":"1"`,
		`"bobEq":"0"`,
	} {
		if !strings.Contains(res, want) {
			t.Fatalf("expected %s in node wasm output, got: %s", want, res)
		}
	}
}

func TestWasmWhileBreakContinueAndNestedIfExecution(t *testing.T) {
	src := `module demo.wasmloops

pub fn while_sum(limit: Int) -> Int {
  let i = 0
  let total = 0
  while i < limit {
    i += 1
    if i % 2 == 0 {
      continue
    }
    if i > 7 {
      break
    }
    total += i
  }
  total
}

pub fn range_break_continue(n: Int) -> Int {
  let acc = 0
  for idx, val in range(1, n) {
    if idx == 1 {
      continue
    }
    if val > 5 {
      break
    }
    acc += val
  }
  acc
}

pub fn list_break_continue() -> Int {
  let acc = 0
  for item in [2, 3, 5, 9, 11] {
    if item == 3 {
      continue
    }
    if item == 9 {
      break
    }
    acc += item
  }
  acc
}
`
	mf, err := parser.ParseFile("wasm_loops.dy", project.KindSource, src)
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
	wasmPath := filepath.Join(t.TempDir(), "loops.wasm")
	if err := os.WriteFile(wasmPath, wasmBytes, 0o644); err != nil {
		t.Fatalf("write wasm: %v", err)
	}

	script := `const fs = require("fs");
(async () => {
  const bytes = fs.readFileSync(process.argv[1]);
  const { instance } = await WebAssembly.instantiate(bytes);
  console.log(JSON.stringify({
    whileSum: instance.exports.while_sum(12n).toString(),
    rangeBC: instance.exports.range_break_continue(10n).toString(),
    listBC: instance.exports.list_break_continue().toString(),
  }));
})();`
	out, err := exec.Command(nodeExe, "-e", script, wasmPath).CombinedOutput()
	if err != nil {
		t.Fatalf("node wasm execution failed: %v\n%s", err, string(out))
	}
	got := string(out)
	// while_sum(12): 1 + 3 + 5 + 7 = 16
	// range_break_continue(10): range(1,10) -> idx 0(1) + skip idx 1(2) + 3 + 4 + 5 = 13
	// list_break_continue(): 2 + (skip 3) + 5 + (stop 9) = 7
	for _, want := range []string{`"whileSum":"16"`, `"rangeBC":"13"`, `"listBC":"7"`} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %s in wasm output, got: %s", want, got)
		}
	}
}

func TestWasmStructsListsEnumsMatchGuardsTryAndInterpStrings(t *testing.T) {
	src := `module demo.wasmfull

pub enum Option<T> {
  Some(T),
  None,
}

pub enum Result<T, E> {
  Ok(T),
  Err(E),
}

pub type Point = {
  x: Int,
  y: Int,
}

pub fn safe_guards(d: Int) -> Int {
  let ok1 = d != 0 && (100 / d) > 5
  let ok2 = d == 0 || (100 / d) > 0
  if ok1 && ok2 {
    1
  } else if ok2 {
    2
  } else {
    0
  }
}

pub fn struct_and_interp(dx: Int) -> Str {
  let p = Point { x: 3, y: 4 }
  p.x += dx
  p.y = p.y * 2
  let ok = p.x > p.y
  "point=(${p.x},${p.y}) ok=${ok}"
}

pub fn list_range_ops() -> Int {
  let xs = [10, 20]
  xs[1] = 25
  xs = push(xs, 35)
  let total = len(xs) * 100
  for x in xs {
    total += x
  }
  let r = 1..=4
  for n in r {
    total += n
  }
  total
}

fn half_even(n: Int) -> Result<Int, Str> {
  if n % 2 != 0 {
    return Result.Err("odd")
  }
  Result.Ok(n / 2)
}

fn sum_halves(a: Int, b: Int) -> Result<Int, Str> {
  let x = half_even(a)?
  let y = half_even(b)?
  Result.Ok(x + y)
}

pub fn eval_try_and_match(a: Int, b: Int) -> Int {
  let res = sum_halves(a, b)
  match res {
    Ok(v) when v > 10 => v * 10,
    Ok(v) => v,
    Err(_) => -1,
  }
}
`
	mf, err := parser.ParseFile("wasm_full.dy", project.KindSource, src)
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
	wasmPath := filepath.Join(t.TempDir(), "wasmfull.wasm")
	if err := os.WriteFile(wasmPath, wasmBytes, 0o644); err != nil {
		t.Fatalf("write wasm: %v", err)
	}

	script := `const fs = require("fs");
(async () => {
  const bytes = fs.readFileSync(process.argv[1]);
  const { instance } = await WebAssembly.instantiate(bytes);
  const dec = new TextDecoder();
  function readStr(fat) {
    const u = BigInt.asUintN(64, fat);
    const ptr = Number(u >> 32n);
    const len = Number(u & 0xffffffffn);
    return dec.decode(new Uint8Array(instance.exports.memory.buffer, ptr, len));
  }
  console.log(JSON.stringify({
    guard0: instance.exports.safe_guards(0n).toString(),
    guard10: instance.exports.safe_guards(10n).toString(),
    guard50: instance.exports.safe_guards(50n).toString(),
    interp10: readStr(instance.exports.struct_and_interp(10n)),
    listOps: instance.exports.list_range_ops().toString(),
    tryBig: instance.exports.eval_try_and_match(12n, 16n).toString(),
    trySmall: instance.exports.eval_try_and_match(4n, 6n).toString(),
    tryErr: instance.exports.eval_try_and_match(4n, 7n).toString(),
  }));
})();`
	out, err := exec.Command(nodeExe, "-e", script, wasmPath).CombinedOutput()
	if err != nil {
		t.Fatalf("node full wasm feature execution failed: %v\n%s", err, string(out))
	}
	got := string(out)
	// list_range_ops: 3*100 + (10+25+35) + (1+2+3+4) = 380
	// eval_try_and_match(12, 16): 6 + 8 = 14 (>10) -> 140
	// eval_try_and_match(4, 6): 2 + 3 = 5 -> 5
	// eval_try_and_match(4, 7): Err -> -1
	for _, want := range []string{
		`"guard0":"2"`,
		`"guard10":"1"`,
		`"guard50":"2"`,
		`"interp10":"point=(13,8) ok=true"`,
		`"listOps":"380"`,
		`"tryBig":"140"`,
		`"trySmall":"5"`,
		`"tryErr":"-1"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %s in wasm output, got: %s", want, got)
		}
	}
}

func TestWasmBuiltinsMembershipSliceAndTwoVarFor(t *testing.T) {
	nodeExe, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available in PATH")
	}

	src := `module demo.wasm_builtins

pub fn check_in_and_strs() -> Str {
  let xs = [1, 20, 7]
  let b_false = 2 in xs
  let b_true = 20 in xs
  let words = ["alpha", "beta", "gamma"]
  let has_beta = "beta" in words
  let sub_ok = "ll" in "hello"
  let sw = starts_with("dyadic.ir", "dyadic")
  let ew = ends_with("dyadic.ir", ".ir")
  let sub = slice("dyadic-lang", 0, 6)
  "${b_false},${b_true},${has_beta},${sub_ok},${sw},${ew},${sub}"
}

pub fn check_lists_and_for() -> Int {
  let nums = 1..=5
  let sub = slice(nums, 1, 4) // [2, 3, 4]
  let rev = reverse(sub)      // [4, 3, 2]
  let idx_weighted = 0
  for i, v in rev {
    idx_weighted += (i + 1) * v
  }
  // idx_weighted = 1*4 + 2*3 + 3*2 = 16
  // sum(nums)=15, min(rev)=2, max(nums)=5 -> 16*100 + 15 + 2 + 5 = 1622
  idx_weighted * 100 + sum(nums) + min(rev) + max(nums)
}
`
	mf, err := parser.ParseFile("builtins.dy", project.KindSource, src)
	if err != nil {
		t.Fatalf("ParseFile failed: %v", err)
	}
	ws := &project.Workspace{
		Files: []project.SourceFile{{RelPath: "builtins.dy", Kind: project.KindSource, Content: src}},
	}
	prog, err := types.Check(ws, []*ast.ModuleFile{mf})
	if err != nil {
		t.Fatalf("types.Check failed: %v", err)
	}
	mod, err := ir.Compile(prog)
	if err != nil {
		t.Fatalf("ir.Compile failed: %v", err)
	}
	wasmBytes, _, err := Compile(mod)
	if err != nil {
		t.Fatalf("wasm.Compile failed: %v", err)
	}
	wasmPath := filepath.Join(t.TempDir(), "builtins.wasm")
	if err := os.WriteFile(wasmPath, wasmBytes, 0o644); err != nil {
		t.Fatalf("write wasm: %v", err)
	}

	script := `const fs = require('fs');
const bytes = fs.readFileSync(process.argv[1]);
(async () => {
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const ex = instance.exports;
  function readStr(packed) {
    const off = Number(BigInt.asUintN(32, packed >> 32n));
    const len = Number(BigInt.asUintN(32, packed));
    const mem = new Uint8Array(ex.memory.buffer, off, len);
    return Buffer.from(mem).toString('utf8');
  }
  console.log(JSON.stringify({
    strRes: readStr(ex.check_in_and_strs()),
    listRes: ex.check_lists_and_for().toString(),
  }));
})();`
	out, err := exec.Command(nodeExe, "-e", script, wasmPath).CombinedOutput()
	if err != nil {
		t.Fatalf("node wasm builtins run failed: %v\n%s", err, string(out))
	}
	got := string(out)
	for _, want := range []string{
		`"strRes":"false,true,true,true,true,true,dyadic"`,
		`"listRes":"1622"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %s in wasm output, got: %s", want, got)
		}
	}
}
