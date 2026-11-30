package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIEndToEndWorkflows(t *testing.T) {
	tmp := t.TempDir()
	projDir := filepath.Join(tmp, "demo")

	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"init", projDir}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("init failed (%d): %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"check", projDir}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("check failed (%d): %s", code, errBuf.String())
	}

	dycPath := filepath.Join(tmp, "demo.dyc")
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"build", "--lock", "-o", dycPath, projDir}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("build failed (%d): %s", code, errBuf.String())
	}

	bundlePath := filepath.Join(tmp, "demo.bundle.json")
	tracePath := filepath.Join(tmp, "demo.trace.json")
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"run", "--bundle", bundlePath, "--trace", tracePath, dycPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("run failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Hello from Dyadic") {
		t.Fatalf("expected greeting output, got %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"verify", bundlePath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("verify failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "VERIFIED") {
		t.Fatalf("expected VERIFIED output, got %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"inspect", dycPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("inspect failed (%d): %s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"export-pog", dycPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("export-pog failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "dyadic.pog.plan/1") {
		t.Fatalf("unexpected POG export: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"replay", "--prev", dycPath, "--trace", tracePath, "--next", dycPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("replay plan failed (%d): %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "preserved=") {
		t.Fatalf("expected preserved summary in replay plan: %s", out.String())
	}

	// Reserved .dyl check
	dylPath := filepath.Join(tmp, "legacy.dyl")
	_ = os.WriteFile(dylPath, []byte("library foo"), 0o644)
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"check", dylPath}, nil, &out, &errBuf); code == 0 {
		t.Fatal("expected check on .dyl file to fail")
	}
	if !strings.Contains(errBuf.String(), ".dyl is reserved") {
		t.Fatalf("expected .dyl reservation diagnostic, got %s", errBuf.String())
	}
}

func TestRepoExamplesCompileRunAndVerify(t *testing.T) {
	root := filepath.Join("..", "..")
	helloDir := filepath.Join(root, "examples", "hello")
	researchDir := filepath.Join(root, "examples", "research-agent")
	coreDyt := filepath.Join(root, "std", "core.dyt")

	tmp := t.TempDir()

	var out, errBuf bytes.Buffer
	if code := runCLI([]string{"check", coreDyt}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("check std/core.dyt failed: %s", errBuf.String())
	}

	helloDYC := filepath.Join(tmp, "hello.dyc")
	helloBundle := filepath.Join(tmp, "hello.bundle.json")
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"build", "-o", helloDYC, helloDir}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("build examples/hello failed: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"run", "--bundle", helloBundle, helloDYC}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("run examples/hello failed: %s", errBuf.String())
	}
	if !strings.Contains(out.String(), "Hello, world!") {
		t.Fatalf("unexpected hello output: %s", out.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"verify", helloBundle}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("verify hello bundle failed: %s", errBuf.String())
	}

	researchDYC := filepath.Join(tmp, "research.dyc")
	researchBundle := filepath.Join(tmp, "research.bundle.json")
	sandbox := filepath.Join(tmp, "sandbox")
	memPath := filepath.Join(tmp, "memory.json")

	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"build", "-o", researchDYC, researchDir}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("build examples/research-agent failed: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{
		"run",
		"--approve",
		"--sandbox", sandbox,
		"--memory", memPath,
		"--bundle", researchBundle,
		"--param", "url=https://dyadic.app/docs",
		researchDYC,
	}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("run examples/research-agent failed: %s", errBuf.String())
	}
	if !strings.Contains(out.String(), "Audit complete for https://dyadic.app/docs") || strings.Contains(out.String(), "[] ") {
		t.Fatalf("unexpected research-agent output: %s", out.String())
	}
	if _, err := os.Stat(filepath.Join(sandbox, "reports", "audit.txt")); err != nil {
		t.Fatalf("expected sandboxed reports/audit.txt artifact: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"verify", researchBundle}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("verify research bundle failed: %s", errBuf.String())
	}

	pyVerifier := os.Getenv("DYADIC_BLACKBOX_REF_VERIFIER")
	if _, err := os.Stat(pyVerifier); err == nil {
		if pyExe, err := exec.LookPath("python"); err == nil {
			cmd := exec.Command(pyExe, pyVerifier, researchBundle)
			if pyOut, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("standalone_verify.py rejected research-agent CLI bundle: %v\n%s", err, string(pyOut))
			}
		}
	}

	// Native dyadic test runner across stdlib and all examples.
	for _, targetDir := range []string{
		filepath.Join(root, "std"),
		helloDir,
		researchDir,
		filepath.Join(root, "examples", "wasm-math"),
	} {
		out.Reset()
		errBuf.Reset()
		if code := runCLI([]string{"test", targetDir}, nil, &out, &errBuf); code != 0 {
			t.Fatalf("dyadic test %s failed (%d):\nstdout:%s\nstderr:%s", targetDir, code, out.String(), errBuf.String())
		}
	}

	// Build WebAssembly & bytecode targets + disassemble pure functions.
	wasmDir := filepath.Join(root, "examples", "wasm-math")
	wasmOut := filepath.Join(tmp, "math.wasm")
	vmOut := filepath.Join(tmp, "math.dybc")
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"build", "-o", wasmOut, wasmDir}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("wasm build failed: %s", errBuf.String())
	}
	if code := runCLI([]string{"build", "--target", "vm", "-o", vmOut, wasmDir}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("vm build failed: %s", errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"disasm", wasmDir}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "fn fib(n):") {
		t.Fatalf("disasm failed (%d): %s %s", code, out.String(), errBuf.String())
	}

	// Build std/math.dy directly to WebAssembly 1.0 target
	mathWasm := filepath.Join(tmp, "std_math.wasm")
	out.Reset()
	errBuf.Reset()
	if code := runCLI([]string{"build", "--target", "wasm", "-o", mathWasm, filepath.Join(root, "std", "math.dy")}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("std/math.dy wasm build failed (%d): %s", code, errBuf.String())
	}
}
