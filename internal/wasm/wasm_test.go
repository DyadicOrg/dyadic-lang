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
