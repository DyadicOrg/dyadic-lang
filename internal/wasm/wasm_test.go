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
