package types

import (
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
)

func parseTestFiles(t *testing.T, specs []struct {
	name string
	kind project.FileKind
	src  string
}) []*ast.ModuleFile {
	t.Helper()
	files := make([]*ast.ModuleFile, 0, len(specs))
	for _, s := range specs {
		mf, err := parser.ParseFile(s.name, s.kind, s.src)
		if err != nil {
			t.Fatalf("parse %s failed: %v", s.name, err)
		}
		files = append(files, mf)
	}
	return files
}

func TestTypeCheckerValidProgram(t *testing.T) {
	files := parseTestFiles(t, []struct {
		name string
		kind project.FileKind
		src  string
	}{
		{
			name: "contracts.dyt",
			kind: project.KindTypes,
			src: `module demo.contracts
pub type Report = {
  url: Str,
  summary: Str,
}
pub cap WebRead {
  effect net.read
  hosts ["dyadic.app"]
  risk read
}
pub cap WorkspaceWrite {
  effect fs.write
  paths ["reports/**"]
  risk mutate
}
pub role reason {
  model: "dyadic/reason-v1"
}
`,
		},
		{
			name: "runtime.dys",
			kind: project.KindSystem,
			src: `system demo.runtime
mode enforce
audit write_ahead
allow WebRead
ask WorkspaceWrite
`,
		},
		{
			name: "main.dyw",
			kind: project.KindWorkflow,
			src: `module demo.main

pub speculatable fx web_fetch(url: Str) -> Tainted<Str> with [WebRead] {
  net.fetch(url)
}

fn label(url: Str) -> Str {
  "source=" + url
}

pub workflow audit(url: Str) -> Report with [WebRead, WorkspaceWrite] {
  agent Analyst using role.reason with [WebRead] {
    instructions: "Summarize cleanly."
  }
  let raw = web_fetch(url) retry 2 backoff 500ms timeout 5s
  let clean = verify(raw) when len(raw) > 0
  let note = agent.run(Analyst, clean)
  require approval("Write audit report") for WorkspaceWrite
  fs.write("reports/out.txt", label(url) + "\n" + note)
  Report { url: url, summary: note }
}
`,
		},
	})

	prog, err := Check(nil, files)
	if err != nil {
		t.Fatalf("expected valid program, got %v", err)
	}
	if prog.SystemMode != "enforce" || prog.SystemAudit != "write_ahead" {
		t.Fatalf("unexpected system config: mode=%s audit=%s", prog.SystemMode, prog.SystemAudit)
	}
}

func TestTypeCheckerRejectsUnsafePrograms(t *testing.T) {
	cases := []struct {
		name    string
		src     string
		wantSub string
	}{
		{
			name: "pure_fn_calls_effect",
			src: `cap Console {
  effect io.write
  risk safe
}
fn bad() -> Void {
  io.print("hi")
}
`,
			wantSub: "pure fn",
		},
		{
			name: "speculatable_uses_mutate_cap",
			src: `cap Disk {
  effect fs.write
  risk mutate
}
speculatable fx bad(p: Str) -> Void with [Disk] {
  fs.write(p, "x")
}
`,
			wantSub: "non-read capability",
		},
		{
			name: "tainted_passed_without_verify",
			src: `cap WebRead {
  effect net.read
  risk read
}
cap Disk {
  effect fs.write
  risk mutate
}
workflow bad(url: Str) -> Void with [WebRead, Disk] {
  let raw = net.fetch(url)
  fs.write("out.txt", raw)
}
`,
			wantSub: "tainted value",
		},
		{
			name: "agent_exceeds_caller_caps",
			src: `cap WebRead {
  effect net.read
  risk read
}
cap DangerShell {
  effect shell.exec
  risk danger
}
role r {
  model: "dyadic/reason-v1"
}
workflow bad() -> Str with [WebRead] {
  agent Esc using role.r with [DangerShell] {
    instructions: "No."
  }
  agent.run(Esc, "hi")
}
`,
			wantSub: "not granted",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			files := parseTestFiles(t, []struct {
				name string
				kind project.FileKind
				src  string
			}{{name: tc.name + ".dy", kind: project.KindSource, src: tc.src}})

			_, err := Check(nil, files)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}

func TestTypeCheckerModulesExhaustiveMatchAndLambdas(t *testing.T) {
	// Unknown import rejected
	badImport := parseTestFiles(t, []struct {
		name string
		kind project.FileKind
		src  string
	}{{
		name: "imp.dy",
		kind: project.KindSource,
		src:  "module app.main\nimport missing.pkg\nfn f() -> Int { 1 }\n",
	}})
	if _, err := Check(nil, badImport); err == nil || !strings.Contains(err.Error(), "unknown imported module") {
		t.Fatalf("expected unknown imported module error, got %v", err)
	}

	// Non-pub cross-module access rejected
	privFiles := parseTestFiles(t, []struct {
		name string
		kind project.FileKind
		src  string
	}{
		{
			name: "lib.dy",
			kind: project.KindSource,
			src:  "module app.lib\nfn secret() -> Int { 42 }\n",
		},
		{
			name: "caller.dy",
			kind: project.KindSource,
			src:  "module app.caller\nimport app.lib\nfn use_it() -> Int { secret() }\n",
		},
	})
	if _, err := Check(nil, privFiles); err == nil || !strings.Contains(err.Error(), "private") {
		t.Fatalf("expected private visibility error, got %v", err)
	}

	// Non-exhaustive enum match rejected
	nonExh := parseTestFiles(t, []struct {
		name string
		kind project.FileKind
		src  string
	}{{
		name: "match.dy",
		kind: project.KindSource,
		src: `enum Status {
  Ok(Str),
  Retry,
  Failed(Str),
}
fn check_s(s: Status) -> Str {
  match s {
    Status.Ok(v) => v,
    Status.Failed(e) => e,
  }
}
`,
	}})
	if _, err := Check(nil, nonExh); err == nil || !strings.Contains(err.Error(), "missing variant") {
		t.Fatalf("expected non-exhaustive match error, got %v", err)
	}

	// Tainted list iterated in for-loop preserves taint on loop element
	taintFor := parseTestFiles(t, []struct {
		name string
		kind project.FileKind
		src  string
	}{{
		name: "loop.dy",
		kind: project.KindSource,
		src: `cap WebRead { effect net.read risk read }
cap Disk { effect fs.write risk mutate }
workflow bad_loop(q: Str) -> Void with [WebRead, Disk] {
  let hits = net.search(q)
  for h in hits {
    fs.write("out/bad.txt", str(h))
  }
}
`,
	}})
	if _, err := Check(nil, taintFor); err == nil || !strings.Contains(err.Error(), "tainted value") {
		t.Fatalf("expected tainted element error inside for loop, got %v", err)
	}
}

func TestTypeCheckerGenericsAndQualifiedImports(t *testing.T) {
	validFiles := parseTestFiles(t, []struct {
		name string
		kind project.FileKind
		src  string
	}{
		{
			name: "helpers.dy",
			kind: project.KindSource,
			src: `module app.helpers
pub type Box<T> = {
  item: T,
}
pub enum Maybe<T> {
  Just(T),
  Nothing,
}
pub enum Either<L, R> {
  Left(L),
  Right(R),
}
pub fn wrap<T>(val: T) -> Maybe<T> {
  Maybe.Just(val)
}
pub fn unbox_or<T>(m: Maybe<T>, fallback: T) -> T {
  match m {
    Just(v) => v,
    Nothing => fallback,
  }
}
pub fn quote_text(s: Str) -> Str {
  "\"" + s + "\""
}
fn hidden_helper() -> Int {
  7
}
`,
		},
		{
			name: "main.dy",
			kind: project.KindSource,
			src: `module app.main
import app.helpers
fn run_demo() -> Str {
  let b = Box { item: 41 }
  let m = helpers.wrap(b.item + 1)
  let n: Maybe<Int> = Maybe.Nothing
  let pick = helpers.unbox_or(m, 0) + helpers.unbox_or(n, 5)
  let ok: Either<Int, Str> = Either.Left(pick)
  let label = match ok {
    Left(v) => str(v),
    Right(msg) => msg,
  }
  app.helpers.quote_text(label)
}
`,
		},
	})
	prog, err := Check(nil, validFiles)
	if err != nil {
		t.Fatalf("unexpected generic/qualified check error: %v", err)
	}
	if len(prog.ResolvedCalls) == 0 {
		t.Fatalf("expected ResolvedCalls to record qualified/enum calls")
	}

	// Reject mismatched generic argument type in parameterized function/enum
	badGeneric := parseTestFiles(t, []struct {
		name string
		kind project.FileKind
		src  string
	}{{
		name: "bad_gen.dy",
		kind: project.KindSource,
		src: `enum Outcome<T, E> {
  Ok(T),
  Err(E),
}
fn wrong_ok() -> Outcome<Int, Str> {
  Outcome.Ok("not_an_int")
}
`,
	}})
	if _, err := Check(nil, badGeneric); err == nil || !strings.Contains(err.Error(), "expected Outcome<Int, Str>") {
		t.Fatalf("expected generic return mismatch error, got %v", err)
	}

	// Reject private qualified call across module boundary
	privQual := parseTestFiles(t, []struct {
		name string
		kind project.FileKind
		src  string
	}{
		{
			name: "mod_a.dy",
			kind: project.KindSource,
			src:  "module app.secretmod\nfn secret_op() -> Int { 9 }\n",
		},
		{
			name: "mod_b.dy",
			kind: project.KindSource,
			src:  "module app.caller\nimport app.secretmod\nfn call_priv() -> Int { secretmod.secret_op() }\n",
		},
	})
	if _, err := Check(nil, privQual); err == nil || !strings.Contains(err.Error(), "private") {
		t.Fatalf("expected private qualified access error, got %v", err)
	}
}

func TestTypeCheckerWhileTryFuncTypesIndexAssignAndModuleFuncs(t *testing.T) {
	files := parseTestFiles(t, []struct {
		name string
		kind project.FileKind
		src  string
	}{
		{
			name: "alpha.dy",
			kind: project.KindSource,
			src: `module pkg.alpha
pub fn score(x: Int) -> Int {
  x + 10
}
`,
		},
		{
			name: "beta.dy",
			kind: project.KindSource,
			src: `module pkg.beta
pub fn score(x: Int) -> Int {
  x * 10
}
`,
		},
		{
			name: "main.dy",
			kind: project.KindSource,
			src: `module pkg.main
import pkg.alpha
import pkg.beta

cap ReadDisk {
  effect fs.read
  paths ["**"]
  risk read
}

cap Shell {
  effect shell.exec
  commands ["go version"]
  risk danger
}

enum Option<T> {
  Some(T),
  None,
}

enum Result<T, E> {
  Ok(T),
  Err(E),
}

fn inc(x: Int) -> Int {
  x + 1
}

fn apply_twice(f: fn(Int) -> Int, x: Int) -> Int {
  f(f(x))
}

fn find_even(xs: List<Int>) -> Option<Int> {
  let i = 0
  while i < len(xs) {
    if xs[i] % 2 == 0 {
      return Option.Some(xs[i])
    }
    i += 1
  }
  Option.None
}

fn try_chains(xs: List<Int>, a: Result<Int, Str>) -> Result<Int, Str> {
  let base = a?
  let counts: Map<Str, Int> = {"total": base}
  counts["total"] += apply_twice(inc, base)
  let total = 0
  let i = 0
  while i < len(xs) {
    i += 1
    if xs[i - 1] < 0 {
      continue
    }
    if xs[i - 1] > 100 {
      break
    }
    total += xs[i - 1]
  }
  Result.Ok(total + counts["total"] + alpha.score(1) + beta.score(2))
}

fn unwrap_opt(o: Option<Int>) -> Option<Int> {
  let v = o?
  Option.Some(v + 1)
}

workflow inspect_env() -> Bool with [ReadDisk, Shell] {
  let ok = fs.exists("notes.txt")
  let entries = fs.list(".")
  let out = shell.exec("go version")
  ok && len(entries) >= 0 && len(out) >= 0
}
`,
		},
	})
	if _, err := Check(nil, files); err != nil {
		t.Fatalf("expected valid checks for while/try/fn-types/index_assign/module funcs, got %v", err)
	}

	rejectCases := []struct {
		name string
		src  string
		want string
	}{
		{
			name: "break_outside_loop",
			src:  "fn bad() -> Int { break\n 1 }\n",
			want: "break",
		},
		{
			name: "continue_outside_loop",
			src:  "fn bad() -> Int { continue\n 1 }\n",
			want: "continue",
		},
		{
			name: "non_bool_while_cond",
			src:  "fn bad() -> Int { while 1 { return 0 }\n 1 }\n",
			want: "Bool",
		},
		{
			name: "try_outside_option_result",
			src:  "enum Result<T, E> { Ok(T), Err(E) }\nfn bad(r: Result<Int, Str>) -> Int { r? }\n",
			want: "Result",
		},
		{
			name: "try_error_mismatch",
			src:  "enum Result<T, E> { Ok(T), Err(E) }\nfn bad(r: Result<Int, Int>) -> Result<Int, Str> { let x = r?\n Result.Ok(x) }\n",
			want: "error type",
		},
	}
	for _, tc := range rejectCases {
		bad := parseTestFiles(t, []struct {
			name string
			kind project.FileKind
			src  string
		}{{name: tc.name + ".dy", kind: project.KindSource, src: tc.src}})
		if _, err := Check(nil, bad); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("case %s: expected error containing %q, got %v", tc.name, tc.want, err)
		}
	}
}
