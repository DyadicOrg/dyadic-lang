package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/interop"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
)

func TestCLIVMBytecodeSchemaVerifyMatrixExportAndSelfHostedCompiler(t *testing.T) {
	tmp := t.TempDir()
	srcPath := filepath.Join(tmp, "pure_ops.dy")
	src := `module demo.cliext

cap Shell {
  effect shell.exec
  commands ["go version"]
  risk danger
}

pub fn fib_iter(n: Int) -> Int {
  let a = 0
  let b = 1
  let i = 0
  while i < n {
    let next = a + b
    a = b
    b = next
    i += 1
  }
  a
}

pub fn double(x: Int) -> Int {
  x * 2
}

workflow show_go() -> Str with [Shell] {
  shell.exec("go version")
}
`
	if err := os.WriteFile(srcPath, []byte(src), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}

	dycPath := filepath.Join(tmp, "pure_ops.dyc")
	dybcPath := filepath.Join(tmp, "pure_ops.dybc")
	dmPath := filepath.Join(tmp, "pure_ops.dm")

	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"build", "-o", dycPath, srcPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("build .dyc failed (%d): %s", code, errBuf.String())
	}
	if code := runCLI([]string{"build", "--target", "vm", "-o", dybcPath, srcPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("build .dybc failed (%d): %s", code, errBuf.String())
	}

	// inspect .dyc --schema
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"inspect", "--schema", dycPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("inspect --schema .dyc failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "module: demo.cliext") {
		t.Fatalf("unexpected inspect .dyc output:\n%s", out.String())
	}

	// inspect .dybc --schema
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"inspect", "--schema", dybcPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("inspect --schema .dybc failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "schema=dyadic.bc/1") || !strings.Contains(out.String(), "fn fib_iter(n):") {
		t.Fatalf("unexpected inspect .dybc output:\n%s", out.String())
	}

	// verify --schema .dyc
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"verify", "--schema", dycPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("verify --schema .dyc failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "VERIFIED ir module=demo.cliext") {
		t.Fatalf("unexpected verify --schema output:\n%s", out.String())
	}

	// run .dybc directly
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"run", "--graph", "fib_iter", "--param", "n=10", dybcPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("run .dybc failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "result: 55") || !strings.Contains(out.String(), "fn=fib_iter status=completed") {
		t.Fatalf("unexpected run .dybc output:\n%s", out.String())
	}

	// run --vm against source file
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"run", "--vm", "--graph", "double", "--param", "x=21", srcPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("run --vm failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "result: 42") {
		t.Fatalf("unexpected run --vm output:\n%s", out.String())
	}

	// run --shell workflow end-to-end
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"run", "--approve", "--shell", "--graph", "show_go", "--sandbox", tmp, srcPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("run --shell failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "go version") {
		t.Fatalf("expected go version from run --shell, got:\n%s", out.String())
	}

	// matrix-export
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"matrix-export", "-o", dmPath, srcPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("matrix-export failed (%d): %s", code, errBuf.String())
	}
	dmBytes, err := os.ReadFile(dmPath)
	if err != nil {
		t.Fatalf("read exported .dm: %v", err)
	}
	if !strings.Contains(string(dmBytes), "fn double(x: Int) -> Int") || strings.Contains(string(dmBytes), "fn fib_iter(") {
		t.Fatalf("unexpected matrix-export output:\n%s", string(dmBytes))
	}

	// Self-hosted compiler end-to-end: compile a Dyadic program via std.compiler -> JSON -> ValidateIRSchema
	driverPath := filepath.Join(tmp, "selfhost_driver.dy")
	driverSrc := `module demo.selfhost_driver
import std.compiler

pub fn compile_selfhost() -> Str {
  let target = "module tiny.ok\ncap Console {\n  effect io.write\n  risk safe\n}\npub fn inc(x: Int) -> Int {\n  return x\n}\nworkflow main() -> Str with [Console] {\n  io.println(\"hi\")\n  \"ok\"\n}"
  let res = compiler.compile_to_ir_json(target)
  match res {
    Ok(raw) => raw,
    Err(e) => e,
  }
}
`
	if err := os.WriteFile(driverPath, []byte(driverSrc), 0o644); err != nil {
		t.Fatalf("write driver: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"run", "--graph", "compile_selfhost", "--json", driverPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("run selfhost_driver failed (%d): %s", code, errBuf.String())
	}
	var runResp struct {
		Output string `json:"output"`
	}
	if err := json.Unmarshal(out.Bytes(), &runResp); err != nil {
		t.Fatalf("unmarshal selfhost_driver result: %v\nraw:\n%s", err, out.String())
	}
	emittedPath := filepath.Join(tmp, "selfhosted.dyc")
	if err := os.WriteFile(emittedPath, []byte(runResp.Output), 0o644); err != nil {
		t.Fatalf("write emitted .dyc: %v", err)
	}
	loadedMod, err := ir.ReadDYC(emittedPath)
	if err != nil {
		t.Fatalf("ReadDYC on self-hosted IR output failed: %v\njson:\n%s", err, runResp.Output)
	}
	if err := interop.ValidateIRSchema(loadedMod); err != nil {
		t.Fatalf("self-hosted compiler output failed ValidateIRSchema: %v\njson:\n%s", err, runResp.Output)
	}
}
