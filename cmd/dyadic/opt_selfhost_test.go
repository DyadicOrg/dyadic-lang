package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/interop"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/runtime"
	"github.com/DyadicOrg/dyadic-lang/internal/vm"
	"github.com/DyadicOrg/dyadic-lang/internal/wasm"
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

func TestSelfHostedCompilerRichFeaturesToVMRuntimeAndWasm(t *testing.T) {
	tmp := t.TempDir()
	driverPath := filepath.Join(tmp, "driver.dy")
	targetSrc := `module demo.selfhost_rich

cap Console {
  effect io.write
  risk safe
}

type Counter = {
  x: Int,
}

enum Grade {
  High,
  Low,
}

fn add_ten(v: Int) -> Int {
  return v + 10
}

pub fn eval_rich(n: Int) -> Int {
  let c = Counter { x: 2 }
  c.x += 3
  let acc = 0
  for i in 0..=4 {
    acc += i
  }
  let has_four = 4 in (0..=4)
  let boosted = acc |> add_ten()
  let bonus = match n {
    x when has_four && x > 5 => 100,
    _ => 1,
  }
  return boosted + c.x + bonus
}

workflow main() -> Int with [Console] {
  io.println("rich-selfhost")
  return 125
}
`
	driverSrc := "module demo.selfhost_rich_driver\nimport std.compiler\n\npub fn compile_target(src: Str) -> Str {\n  match compiler.compile_to_ir_json(src) {\n    Ok(js) => js,\n    Err(e) => \"ERR:\" + e,\n  }\n}\n"
	if err := os.WriteFile(driverPath, []byte(driverSrc), 0o644); err != nil {
		t.Fatalf("write driver.dy: %v", err)
	}
	_, _, driverMod, err := compileTarget(driverPath)
	if err != nil {
		t.Fatalf("compileTarget driver.dy failed: %v", err)
	}
	driverBM, err := vm.Compile(driverMod)
	if err != nil {
		t.Fatalf("vm.Compile driver failed: %v", err)
	}
	resAny, err := vm.Execute(driverBM, "compile_target", []any{targetSrc}, 3000000)
	if err != nil {
		t.Fatalf("vm.Execute compile_target failed: %v", err)
	}
	emittedJSON, ok := resAny.(string)
	if !ok || strings.HasPrefix(emittedJSON, "ERR:") {
		t.Fatalf("self-hosted compiler error: %v", resAny)
	}
	dycPath := filepath.Join(tmp, "rich.dyc")
	if err := os.WriteFile(dycPath, []byte(emittedJSON), 0o644); err != nil {
		t.Fatalf("write rich.dyc: %v", err)
	}
	compiledMod, err := ir.ReadDYC(dycPath)
	if err != nil {
		t.Fatalf("ir.ReadDYC failed: %v\nJSON:\n%s", err, emittedJSON)
	}
	if err := interop.ValidateIRSchema(compiledMod); err != nil {
		t.Fatalf("ValidateIRSchema failed: %v", err)
	}
	if len(compiledMod.Types) != 1 || compiledMod.Types[0].Name != "Counter" {
		t.Fatalf("expected Counter in self-hosted IRModule.Types, got %+v", compiledMod.Types)
	}
	if len(compiledMod.Enums) != 1 || compiledMod.Enums[0].Name != "Grade" {
		t.Fatalf("expected Grade in self-hosted IRModule.Enums, got %+v", compiledMod.Enums)
	}

	// Execute on VM: acc=(0+1+2+3+4)=10 -> boosted=20, c.x=5, bonus=100 -> 125
	compiledBM, err := vm.Compile(compiledMod)
	if err != nil {
		t.Fatalf("vm.Compile self-hosted module failed: %v", err)
	}
	gotVM, err := vm.Execute(compiledBM, "eval_rich", []any{int64(9)}, 50000)
	if err != nil {
		t.Fatalf("vm.Execute eval_rich failed: %v", err)
	}
	if gotVM != int64(125) {
		t.Fatalf("expected VM eval_rich(9) == 125, got %#v", gotVM)
	}

	// Execute workflow on runtime engine
	var wfOut bytes.Buffer
	runRes, err := runtime.Run(context.Background(), compiledMod, "main", nil, runtime.Options{Stdout: &wfOut})
	if err != nil {
		t.Fatalf("runtime.Run self-hosted rich workflow failed: %v", err)
	}
	if runRes.Output != int64(125) || !strings.Contains(wfOut.String(), "rich-selfhost") {
		t.Fatalf("unexpected runtime output %#v / stdout %q", runRes.Output, wfOut.String())
	}

	// Compile self-hosted IR straight to Wasm 1.0 and execute under Node 24!
	wasmBytes, exports, err := wasm.Compile(compiledMod)
	if err != nil {
		t.Fatalf("wasm.Compile self-hosted IR failed: %v", err)
	}
	if len(exports) == 0 {
		t.Fatalf("expected Wasm exports from self-hosted IR")
	}
	if nodeExe, err := exec.LookPath("node"); err == nil {
		wasmPath := filepath.Join(tmp, "rich.wasm")
		if err := os.WriteFile(wasmPath, wasmBytes, 0o644); err != nil {
			t.Fatalf("write rich.wasm: %v", err)
		}
		nodeScript := `const fs=require('fs'); WebAssembly.instantiate(fs.readFileSync(process.argv[1]), {}).then(({instance}) => console.log(instance.exports.eval_rich(9n).toString()));`
		out, err := exec.Command(nodeExe, "-e", nodeScript, wasmPath).CombinedOutput()
		if err != nil {
			t.Fatalf("node self-hosted wasm execution failed: %v\n%s", err, string(out))
		}
		if strings.TrimSpace(string(out)) != "125" {
			t.Fatalf("expected node Wasm eval_rich(9) == 125, got %q", strings.TrimSpace(string(out)))
		}
	}
}

func TestSelfHostedCompilerPhase4AndBootstrap(t *testing.T) {
	tmp := t.TempDir()
	driverPath := filepath.Join(tmp, "driver.dy")
	driverSrc := "module demo.bootstrap_driver\nimport std.compiler\n\npub fn compile_target(src: Str) -> Str {\n  match compiler.compile_to_ir_json(src) {\n    Ok(js) => js,\n    Err(e) => \"ERR:\" + e,\n  }\n}\n"
	if err := os.WriteFile(driverPath, []byte(driverSrc), 0o644); err != nil {
		t.Fatalf("write driver.dy: %v", err)
	}
	_, _, driverMod, err := compileTarget(driverPath)
	if err != nil {
		t.Fatalf("compileTarget driver.dy failed: %v", err)
	}
	driverBM, err := vm.Compile(driverMod)
	if err != nil {
		t.Fatalf("vm.Compile driver failed: %v", err)
	}

	compileWithStage1 := func(name, src string) *ir.IRModule {
		t.Helper()
		resAny, err := vm.Execute(driverBM, "compile_target", []any{src}, 40000000)
		if err != nil {
			t.Fatalf("Stage 1 vm.Execute(%s) failed: %v", name, err)
		}
		js, ok := resAny.(string)
		if !ok || strings.HasPrefix(js, "ERR:") {
			t.Fatalf("Stage 1 compiler error on %s: %v", name, resAny)
		}
		t.Logf("Stage 1 compiled %s (%d bytes -> %d IR bytes)", name, len(src), len(js))
		dycPath := filepath.Join(tmp, filepath.Base(name)+".dyc")
		if err := os.WriteFile(dycPath, []byte(js), 0o644); err != nil {
			t.Fatalf("write %s.dyc: %v", name, err)
		}
		mod, err := ir.ReadDYC(dycPath)
		if err != nil {
			t.Fatalf("ir.ReadDYC(%s) failed: %v\nJSON:\n%s", name, err, js)
		}
		if err := interop.ValidateIRSchema(mod); err != nil {
			t.Fatalf("ValidateIRSchema(%s) failed: %v\nJSON:\n%s", name, err, js)
		}
		return mod
	}

	phase4Sample := `module demo.phase4
cap WebRead {
  effect net.read
  hosts ["dyadic.app"]
  risk read
}
role reason {
  model: "dyadic/reason-v1"
  fallback: ["dyadic/fast-v1"]
  free_only: false
}
budget fast {
  calls: 8
  nodes: 16
  concurrency: 2
  cost: 0.25 USD
  wall: 5s
}
pub fn sig_stub(x: Int) -> Int
pub fn apply<T>(v: T, f: fn(T) -> T) -> T {
  let id0 = () => v
  let add2 = (a: Int, b) => a + b
  let inc1 = y => {
    let z = y + 1
    z
  }
  f(id0())
}
pub speculatable fx read_u(u: Str) -> Str with [WebRead] {
  "hi ${u}\n\$ok"
}
workflow main(ok: Bool, u: Str) -> Str with [WebRead] within fast {
  agent scout using role.reason with [WebRead] {
    instructions: "concise"
    memory: false
  }
  let raw = read_u(u)
  let verified = verify(raw) when ok
  let out = agent.run(scout, verified) retry 2 backoff 500ms timeout 2s when ok on failure continue
  return "done ${out}"
}
test "embedded" {
  assert_eq(apply(7, x => x), 7)
}`
	p4Mod := compileWithStage1("demo.phase4", phase4Sample)
	_ = p4Mod

	builtins := std.BuiltinModules()
	var selfhostMod, compilerMod *ir.IRModule
	for _, stdName := range []string{"std.math", "std.collections", "std.text", "std.verify", "std.selfhost", "std.compiler"} {
		b, ok := builtins[stdName]
		if !ok {
			t.Fatalf("missing embedded %s", stdName)
		}
		mod := compileWithStage1(stdName, b.Content)
		if stdName == "std.selfhost" {
			selfhostMod = mod
		}
		if stdName == "std.compiler" {
			compilerMod = mod
		}
	}

	contractsPath := filepath.Join("..", "..", "examples", "research-agent", "contracts.dyt")
	contractsBytes, err := os.ReadFile(contractsPath)
	if err != nil {
		t.Fatalf("read research-agent/contracts.dyt: %v", err)
	}
	contractsMod := compileWithStage1("research.contracts", string(contractsBytes))
	if len(contractsMod.Capabilities) != 5 || len(contractsMod.Roles) != 1 {
		t.Fatalf("expected 5 caps and 1 role in self-compiled contracts.dyt, got caps=%d roles=%d", len(contractsMod.Capabilities), len(contractsMod.Roles))
	}

	researchPath := filepath.Join("..", "..", "examples", "research-agent", "main.dyw")
	researchBytes, err := os.ReadFile(researchPath)
	if err != nil {
		t.Fatalf("read research-agent/main.dyw: %v", err)
	}
	// Self-contained single-unit compilation combining contracts.dyt declarations + main.dyw body
	combinedResearch := strings.Replace(string(researchBytes), "import research.contracts\n", string(contractsBytes)+"\n", 1)
	combinedResearch = strings.Replace(combinedResearch, "module research.contracts\n", "", 1)
	researchMod := compileWithStage1("research.main", combinedResearch)
	if len(researchMod.Graphs) != 1 || len(researchMod.Graphs[0].Agents) != 1 {
		t.Fatalf("expected 1 workflow graph and 1 agent in self-compiled research-agent, got %+v", researchMod.Graphs)
	}

	// Stage 2 Bootstrap: link Stage 1 self-compiled std.selfhost + std.compiler IR modules,
	// compile to VM bytecode, and use Stage 2 to compile a workflow program to executable IR!
	stage2IR := *compilerMod
	stage2IR.Types = slices.Concat(selfhostMod.Types, compilerMod.Types)
	stage2IR.Enums = slices.Concat(selfhostMod.Enums, compilerMod.Enums)
	stage2IR.Functions = slices.Concat(selfhostMod.Functions, compilerMod.Functions)
	stage2IR.Functions = append(stage2IR.Functions, ir.IRFunction{
		Name:       "compile_target",
		Module:     "std.compiler",
		Pub:        true,
		Params:     []ir.IRParam{{Name: "src", Type: "Str"}},
		ReturnType: "Str",
		Body: []ir.IRStmt{
			{
				Kind: "expr",
				Expr: &ir.IRExpr{
					Kind: "match",
					Cond: &ir.IRExpr{
						Kind: "call",
						Name: "compile_to_ir_json",
						Args: []ir.IRExpr{{Kind: "var", Name: "src"}},
					},
					Arms: []ir.IRMatchArm{
						{Pattern: "Ok", Bind: "js", Binds: []string{"js"}, Body: ir.IRExpr{Kind: "var", Name: "js"}},
						{Pattern: "Err", Bind: "e", Binds: []string{"e"}, Body: ir.IRExpr{Kind: "binary", Name: "+", Args: []ir.IRExpr{{Kind: "lit", LitKind: "string", Value: "ERR:"}, {Kind: "var", Name: "e"}}}},
					},
				},
			},
		},
	})

	stage2BM, err := vm.Compile(&stage2IR)
	if err != nil {
		t.Fatalf("Stage 2 vm.Compile(selfhost+compiler) failed: %v", err)
	}
	sampleSrc := `module demo.stage2

cap Console {
  effect io.write
  risk safe
}

pub fn fib(n: Int) -> Int {
  let double = x => x * 2
  if n <= 1 { return double(n) }
  return fib(n - 1) + fib(n - 2)
}

workflow main(x: Int) -> Int with [Console] {
  let v = fib(x)
  io.println("stage2=${v}")
  return v
}
`
	stage2Out, err := vm.Execute(stage2BM, "compile_target", []any{sampleSrc}, 50000000)
	if err != nil {
		t.Fatalf("Stage 2 vm.Execute(compile_target) failed: %v", err)
	}
	stage2JSON, ok := stage2Out.(string)
	if !ok || strings.HasPrefix(stage2JSON, "ERR:") {
		t.Fatalf("Stage 2 compiler returned error: %v", stage2Out)
	}
	stage2Dyc := filepath.Join(tmp, "stage2_out.dyc")
	if err := os.WriteFile(stage2Dyc, []byte(stage2JSON), 0o644); err != nil {
		t.Fatalf("write stage2_out.dyc: %v", err)
	}
	outMod, err := ir.ReadDYC(stage2Dyc)
	if err != nil {
		t.Fatalf("Stage 2 ir.ReadDYC failed: %v\nJSON:\n%s", err, stage2JSON)
	}
	if err := interop.ValidateIRSchema(outMod); err != nil {
		t.Fatalf("Stage 2 ValidateIRSchema failed: %v", err)
	}
	outBM, err := vm.Compile(outMod)
	if err != nil {
		t.Fatalf("vm.Compile(Stage 2 output) failed: %v", err)
	}
	// fib(0)=0, fib(1)=2, fib(2)=2, fib(3)=4, fib(4)=6, fib(5)=10
	gotFib, err := vm.Execute(outBM, "fib", []any{int64(5)}, 50000)
	if err != nil {
		t.Fatalf("vm.Execute Stage 2 compiled fib(5) failed: %v", err)
	}
	if gotFib != int64(10) {
		t.Fatalf("expected Stage 2 compiled fib(5) == 10, got %#v", gotFib)
	}
	var wfOut bytes.Buffer
	runRes, err := runtime.Run(context.Background(), outMod, "main", map[string]any{"x": int64(5)}, runtime.Options{Stdout: &wfOut})
	if err != nil {
		t.Fatalf("runtime.Run Stage 2 compiled workflow failed: %v", err)
	}
	if runRes.Output != int64(10) || !strings.Contains(wfOut.String(), "stage2=10") {
		t.Fatalf("unexpected Stage 2 workflow result=%#v stdout=%q", runRes.Output, wfOut.String())
	}
}
