package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestREPLInteractiveSession(t *testing.T) {
	script := strings.Join([]string{
		"import std.math",
		"fn double(n: Int) -> Int {",
		"  n * 2",
		"}",
		"let x = math.clamp(15, 0, 10)",
		"double(x) + 1",
		":type [1, 2, 3]",
		":type double(x)",
		":bc double(x)",
		":reset",
		"import std.selfhost",
		"selfhost.count_keywords(\"pub fn f() -> Int { return 1 }\")",
		":type selfhost.scan_tokens(\"let x = 1\")",
		"1 + 2",
		":quit",
	}, "\n") + "\n"

	var out, errBuf bytes.Buffer
	code := runCLI([]string{"repl"}, strings.NewReader(script), &out, &errBuf)
	if code != 0 {
		t.Fatalf("repl failed (%d): %s\nstdout:\n%s", code, errBuf.String(), out.String())
	}
	if errBuf.Len() > 0 {
		t.Fatalf("unexpected repl stderr: %s", errBuf.String())
	}

	got := out.String()
	for _, want := range []string{
		"imported std.math",
		"defined",
		"x = 10",
		"21",
		"List<Int>",
		"Int",
		"fn double(n):",
		"session cleared",
		"imported std.selfhost",
		"List<Token>",
		"3",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in REPL output, got:\n%s", want, got)
		}
	}
}

func TestREPLASTRoutingCapsAndMutations(t *testing.T) {
	script := strings.Join([]string{
		"cap DiskRead {",
		"  effect fs.read",
		"  paths [\"**\"]",
		"  risk read",
		"}",
		":bc 1 + 2",
		"let m = {\"count\": 1}",
		"m[\"count\"] += 4",
		"m[\"count\"]",
		"fs.exists(\"missing.txt\")",
		"import std.compiler",
		"let ir_res = compiler.compile_to_ir_json(\"fn add(x: Int) -> Int { return x }\")",
		":type ir_res",
		":quit",
	}, "\n") + "\n"

	var out, errBuf bytes.Buffer
	code := runCLI([]string{"repl", "--sandbox", t.TempDir()}, strings.NewReader(script), &out, &errBuf)
	if code != 0 {
		t.Fatalf("repl failed (%d): %s\nstdout:\n%s", code, errBuf.String(), out.String())
	}
	if errBuf.Len() > 0 {
		t.Fatalf("unexpected repl stderr: %s", errBuf.String())
	}
	got := out.String()
	for _, want := range []string{
		"fn __repl_eval():",
		"m = {\"count\":5}",
		"5",
		"false",
		"imported std.compiler",
		"Result<Str, Str>",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in REPL AST routing output, got:\n%s", want, got)
		}
	}
}
