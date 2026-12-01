package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/interop"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/runtime"
	"github.com/DyadicOrg/dyadic-lang/internal/vm"
	"github.com/DyadicOrg/dyadic-lang/std"
)

func TestCLIOptFlagAcrossBuildDisasmRunAndInspect(t *testing.T) {
	tmp := t.TempDir()
	srcPath := filepath.Join(tmp, "opt_demo.dy")
	src := `module demo.cli_opt

cap Console {
  effect io.write
  risk safe
}

pub fn calc(x: Int) -> Int {
  let base = 2 + 3 * 4
  let same = x + 0
  let drop_zero = same * 0
  if false {
    return 999
  } else {
    return base + drop_zero + same
  }
}

workflow main(x: Int) -> Int with [Console] {
  let unused_pure = 10 + 20
  let v = calc(x)
  io.println("calc=" + str(v))
  v
}
`
	if err := os.WriteFile(srcPath, []byte(src), 0o644); err != nil {
		t.Fatalf("write opt_demo.dy: %v", err)
	}

	dycPath := filepath.Join(tmp, "opt_demo.opt.dyc")
	var stdout, stderr bytes.Buffer
	if code := cmdBuild([]string{"--opt", "-o", dycPath, srcPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("cmdBuild --opt failed (code=%d): %s", code, stderr.String())
	}

	rawDyc, err := os.ReadFile(dycPath)
	if err != nil {
		t.Fatalf("read built .dyc: %v", err)
	}
	if strings.Contains(string(rawDyc), "999") {
		t.Fatalf("expected constant dead if branch 999 to be pruned from optimized .dyc:\n%s", string(rawDyc))
	}
	optMod, err := ir.ReadDYC(dycPath)
	if err != nil {
		t.Fatalf("ReadDYC failed: %v", err)
	}
	if len(optMod.Graphs) != 1 {
		t.Fatalf("expected 1 graph in optimized .dyc, got %d", len(optMod.Graphs))
	}
	for _, n := range optMod.Graphs[0].Nodes {
		if n.Bind == "unused_pure" {
			t.Fatalf("expected unreachable pure DAG node unused_pure to be pruned, nodes=%+v", optMod.Graphs[0].Nodes)
		}
	}

	stdout.Reset()
	stderr.Reset()
	if code := cmdDisasm([]string{"--opt", srcPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("cmdDisasm --opt failed (code=%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "fn calc") {
		t.Fatalf("expected fn calc in disasm --opt output, got %s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := cmdInspect([]string{"--opt", srcPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("cmdInspect --opt failed (code=%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "demo.cli_opt") {
		t.Fatalf("expected demo.cli_opt in inspect --opt output, got %s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := cmdRun([]string{"--opt", "--graph", "main", "--param", "x=5", srcPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("cmdRun --opt failed (code=%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "calc=19") || !strings.Contains(stdout.String(), "result: 19") {
		t.Fatalf("expected optimized workflow result 19 and stdout calc=19, got:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := cmdRun([]string{"--opt", "--vm", "--graph", "calc", "--param", "x=5", srcPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("cmdRun --opt --vm failed (code=%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "result: 19") {
		t.Fatalf("expected optimized VM result 19, got:\n%s", stdout.String())
	}
}

func TestSelfHostedCompilerEmitsExecutableIR(t *testing.T) {
	// Load std/compiler.dy via built-in workspace helper and compile target source inside Dyadic VM/Runtime.
	tmp := t.TempDir()
	driverPath := filepath.Join(tmp, "driver.dy")
	targetSrc := `module demo.selfcompiled

cap Console {
  effect io.write
  risk safe
}

pub fn sum_to(n: Int) -> Int {
  let acc = 0
  let i = 1
  while i <= n {
    acc += i
    i += 1
  }
  return acc
}

workflow main() -> Int with [Console] {
  io.println("selfhost-ok")
  return 15
}
`
	driverSrc := "module demo.selfhost_driver\nimport std.compiler\n\npub fn compile_target(src: Str) -> Str {\n  match compiler.compile_to_ir_json(src) {\n    Ok(js) => js,\n    Err(e) => \"ERR:\" + e,\n  }\n}\n"
	if err := os.WriteFile(driverPath, []byte(driverSrc), 0o644); err != nil {
		t.Fatalf("write driver.dy: %v", err)
	}

	// Ensure embedded std files parse cleanly inside compileTarget.
	if _, ok := std.BuiltinModules()["std.compiler"]; !ok {
		t.Fatalf("missing embedded std.compiler module")
	}
	_, _, driverMod, err := compileTarget(driverPath)
	if err != nil {
		t.Fatalf("compileTarget driver.dy failed: %v", err)
	}
	driverBM, err := vm.Compile(driverMod)
	if err != nil {
		t.Fatalf("vm.Compile driver failed: %v", err)
	}
	resAny, err := vm.Execute(driverBM, "compile_target", []any{targetSrc}, 2000000)
	if err != nil {
		t.Fatalf("vm.Execute compile_target failed: %v", err)
	}
	emittedJSON, ok := resAny.(string)
	if !ok {
		t.Fatalf("expected string IR JSON from self-hosted compiler, got %T (%v)", resAny, resAny)
	}
	if strings.HasPrefix(emittedJSON, "ERR:") {
		t.Fatalf("self-hosted compiler returned error: %s", emittedJSON)
	}

	emittedDYC := filepath.Join(tmp, "selfcompiled.dyc")
	if err := os.WriteFile(emittedDYC, []byte(emittedJSON), 0o644); err != nil {
		t.Fatalf("write selfcompiled.dyc: %v", err)
	}

	compiledMod, err := ir.ReadDYC(emittedDYC)
	if err != nil {
		t.Fatalf("ir.ReadDYC failed on self-hosted IR: %v\nJSON:\n%s", err, emittedJSON)
	}
	if err := interop.ValidateIRSchema(compiledMod); err != nil {
		t.Fatalf("interop.ValidateIRSchema failed on self-hosted IR: %v\nJSON:\n%s", err, emittedJSON)
	}

	// Execute pure function `sum_to(5)` compiled by std.compiler on Go bytecode VM.
	compiledBM, err := vm.Compile(compiledMod)
	if err != nil {
		t.Fatalf("vm.Compile self-hosted module failed: %v", err)
	}
	sumVal, err := vm.Execute(compiledBM, "sum_to", []any{int64(5)}, 50000)
	if err != nil {
		t.Fatalf("vm.Execute sum_to(5) failed: %v", err)
	}
	if sumVal != int64(15) {
		t.Fatalf("expected self-compiled sum_to(5) == 15, got %#v", sumVal)
	}

	// Execute workflow `main` compiled by std.compiler on Dyadic runtime engine.
	var wfOut bytes.Buffer
	runRes, err := runtime.Run(context.Background(), compiledMod, "main", nil, runtime.Options{Stdout: &wfOut})
	if err != nil {
		t.Fatalf("runtime.Run self-hosted workflow failed: %v\nJSON:\n%s", err, emittedJSON)
	}
	if runRes.Output != int64(15) {
		t.Fatalf("expected self-compiled workflow main output 15, got %#v (status=%s)", runRes.Output, runRes.Status)
	}
	if !strings.Contains(wfOut.String(), "selfhost-ok") {
		t.Fatalf("expected workflow stdout to contain \"selfhost-ok\", got %q", wfOut.String())
	}
}
