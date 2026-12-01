// Command dyadic compiles, checks, runs, verifies, and inspects Dyadic programs and workflows.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/blackbox"
	"github.com/DyadicOrg/dyadic-lang/internal/format"
	"github.com/DyadicOrg/dyadic-lang/internal/interop"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/lsp"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/replay"
	"github.com/DyadicOrg/dyadic-lang/internal/runtime"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
	"github.com/DyadicOrg/dyadic-lang/internal/vm"
	"github.com/DyadicOrg/dyadic-lang/internal/wasm"
	"github.com/DyadicOrg/dyadic-lang/std"
)

var version = "0.2.0"

func versionString() string {
	return fmt.Sprintf("dyadic %s (ir=dyadic.ir/1 bc=dyadic.bc/1 wasm=1.0 bundle=dyadic.blackbox.bundle/1)", version)
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runCLI(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "version", "-v", "--version":
		fmt.Fprintln(stdout, versionString())
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "check":
		return cmdCheck(rest, stdout, stderr)
	case "build":
		return cmdBuild(rest, stdout, stderr)
	case "run":
		return cmdRun(rest, stdout, stderr)
	case "test":
		return cmdTest(rest, stdout, stderr)
	case "disasm":
		return cmdDisasm(rest, stdout, stderr)
	case "inspect":
		return cmdInspect(rest, stdout, stderr)
	case "verify":
		return cmdVerify(rest, stdout, stderr)
	case "replay":
		return cmdReplay(rest, stdout, stderr)
	case "export-pog":
		return cmdExportPOG(rest, stdout, stderr)
	case "matrix-check":
		return cmdMatrixCheck(rest, stdout, stderr)
	case "matrix-export":
		return cmdMatrixExport(rest, stdout, stderr)
	case "lsp":
		if err := lsp.NewServer().Serve(stdin, stdout); err != nil {
			fmt.Fprintf(stderr, "lsp error: %v\n", err)
			return 1
		}
		return 0
	case "repl":
		return cmdREPL(rest, stdin, stdout, stderr)
	case "fmt":
		return cmdFmt(rest, stdout, stderr)
	case "init":
		return cmdInit(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n", sub)
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Dyadic compiler, runtime, and evidence CLI")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  dyadic <command> [flags] <path>")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  check         Parse and type/capability/taint check a file or workspace")
	fmt.Fprintln(w, "  build          Compile workspace to .dyc (ir), .dybc (vm), or .wasm binary")
	fmt.Fprintln(w, "  run            Execute a workspace, source file, .dyc IR, or .dybc bytecode")
	fmt.Fprintln(w, "  test           Execute embedded test blocks in a workspace or source file")
	fmt.Fprintln(w, "  disasm         Disassemble pure functions into dyadic.bc/1 VM instructions")
	fmt.Fprintln(w, "  inspect        Print IR/bytecode summary, capabilities, budgets, and schemas")
	fmt.Fprintln(w, "  verify         Verify a Black Box bundle or --schema IR/evidence file")
	fmt.Fprintln(w, "  replay         Diff prior IR and recorded trace against updated IR and replay safely")
	fmt.Fprintln(w, "  export-pog     Export an IR graph as a Dyadic Server /v1/pog JSON plan")
	fmt.Fprintln(w, "  matrix-check   Inspect functions compatible with pure deterministic Matrix (.dm)")
	fmt.Fprintln(w, "  matrix-export  Export deterministic pure functions as a Matrix (.dm) subset")
	fmt.Fprintln(w, "  lsp            Run Language Server Protocol over stdio")
	fmt.Fprintln(w, "  repl           Start an interactive Dyadic evaluation and type/bytecode shell")
	fmt.Fprintln(w, "  fmt            Format Dyadic source files consistently")
	fmt.Fprintln(w, "  init           Scaffold a new Dyadic project")
	fmt.Fprintln(w, "  version        Show toolchain and schema versions")
}

type paramFlags map[string]any

func (p *paramFlags) String() string { return fmt.Sprintf("%v", map[string]any(*p)) }
func (p *paramFlags) Set(v string) error {
	eq := strings.IndexByte(v, '=')
	if eq <= 0 {
		return fmt.Errorf("expected key=value parameter, got %q", v)
	}
	if *p == nil {
		*p = make(map[string]any)
	}
	k := v[:eq]
	raw := v[eq+1:]
	if raw == "true" {
		(*p)[k] = true
	} else if raw == "false" {
		(*p)[k] = false
	} else if iv, err := strconv.ParseInt(raw, 10, 64); err == nil {
		(*p)[k] = iv
	} else if fv, err := strconv.ParseFloat(raw, 64); err == nil {
		(*p)[k] = fv
	} else {
		(*p)[k] = raw
	}
	return nil
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	var flags, pos []string
	boolFlags := map[string]bool{}
	fs.VisitAll(func(f *flag.Flag) {
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			boolFlags[f.Name] = true
		}
	})
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if strings.ContainsRune(name, '=') {
				continue
			}
			if !boolFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return fs.Parse(append(flags, pos...))
}

func compileTarget(target string) (*project.Workspace, *types.Program, *ir.IRModule, error) {
	if strings.EqualFold(filepath.Ext(target), ".dyc") {
		mod, err := ir.ReadDYC(target)
		return nil, nil, mod, err
	}
	ws, err := project.Load(target)
	if err != nil {
		return nil, nil, nil, err
	}
	parsed := make([]*ast.ModuleFile, 0, len(ws.Files))
	loadedMods := make(map[string]bool)
	for _, sf := range ws.Files {
		mf, err := parser.ParseFile(sf.RelPath, sf.Kind, sf.Content)
		if err != nil {
			return ws, nil, nil, err
		}
		parsed = append(parsed, mf)
		if mf.Module != "" {
			loadedMods[mf.Module] = true
		}
		if mf.Package != nil && mf.Package.Name != "" {
			loadedMods[mf.Package.Name] = true
		}
	}

	// Load embedded std.* modules imported by parsed workspace files.
	builtins := std.BuiltinModules()
	for i := 0; i < len(parsed); i++ {
		for _, imp := range parsed[i].Imports {
			if loadedMods[imp.Path] {
				continue
			}
			if b, ok := builtins[imp.Path]; ok {
				loadedMods[imp.Path] = true
				kind, _ := project.ValidateExtension(b.Path)
				mf, err := parser.ParseFile(b.Path, kind, b.Content)
				if err != nil {
					return ws, nil, nil, err
				}
				parsed = append(parsed, mf)
			}
		}
	}

	prog, err := types.Check(ws, parsed)
	if err != nil {
		return ws, prog, nil, err
	}
	mod, err := ir.Compile(prog)
	if err != nil {
		return ws, prog, nil, err
	}
	return ws, prog, mod, nil
}

func writeDiagnosticsError(stderr io.Writer, ws *project.Workspace, err error) {
	fmt.Fprintln(stderr, err.Error())
	if ws == nil {
		return
	}
	de, ok := err.(*types.DiagnosticsError)
	if !ok {
		return
	}
	fileMap := make(map[string][]string, len(ws.Files))
	for _, sf := range ws.Files {
		fileMap[sf.RelPath] = strings.Split(sf.Content, "\n")
	}
	for _, d := range de.Diagnostics {
		lines := fileMap[d.Span.File]
		if d.Span.Line >= 1 && d.Span.Line <= len(lines) {
			srcLine := lines[d.Span.Line-1]
			col := d.Span.Col - 1
			if col < 0 {
				col = 0
			}
			length := d.Span.Length
			if length < 1 {
				length = 1
			}
			fmt.Fprintf(stderr, "  %4d | %s\n", d.Span.Line, srcLine)
			fmt.Fprintf(stderr, "       | %s%s\n", strings.Repeat(" ", col), strings.Repeat("^", length))
		}
	}
}

func verifyLockfile(ws *project.Workspace, mod *ir.IRModule) error {
	if ws == nil || ws.Lockfile == nil || len(ws.Lockfile.Packages) == 0 {
		return errors.New("locked check requested but dyadic.lock contains no [[package]] records")
	}
	for _, pkg := range ws.Lockfile.Packages {
		if pkg.Name == ws.Manifest.Package.Name && pkg.SHA256 != "" && pkg.SHA256 != mod.SourceSHA256 {
			return fmt.Errorf("dyadic.lock source hash mismatch for %q: locked %s != current %s", pkg.Name, shortHash(pkg.SHA256), shortHash(mod.SourceSHA256))
		}
	}
	return nil
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON summary")
	locked := fs.Bool("locked", false, "verify dyadic.lock source hashes match current workspace")
	if err := parseFlags(fs, args); err != nil {
		return 2
	}
	target := "."
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	ws, prog, mod, err := compileTarget(target)
	if err != nil {
		if *jsonOut && prog != nil && len(prog.Diagnostics) > 0 {
			_ = json.NewEncoder(stdout).Encode(map[string]any{"ok": false, "diagnostics": prog.Diagnostics})
		} else {
			writeDiagnosticsError(stderr, ws, err)
		}
		return 1
	}
	if *locked {
		if err := verifyLockfile(ws, mod); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
	}
	if *jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"ok":            true,
			"module":        mod.Module,
			"files":         len(ws.Files),
			"review_sha256": mod.ReviewSHA256,
		})
		return 0
	}
	fileCount := 0
	if ws != nil {
		fileCount = len(ws.Files)
	}
	fmt.Fprintf(stdout, "ok module=%s files=%d graphs=%d caps=%d tests=%d review=%s\n",
		mod.Module, fileCount, len(mod.Graphs), len(mod.Capabilities), len(mod.Tests), shortHash(mod.ReviewSHA256))
	return 0
}

func cmdBuild(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("o", "", "output artifact path")
	targetFmt := fs.String("target", "", "build target: ir (.dyc), vm (.dybc), or wasm (.wasm)")
	writeLock := fs.Bool("lock", false, "write updated dyadic.lock")
	optIR := fs.Bool("opt", false, "run canonical dyadic.ir/1 optimization pass before emission")
	if err := parseFlags(fs, args); err != nil {
		return 2
	}
	target := "."
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	ws, _, mod, err := compileTarget(target)
	if err != nil {
		writeDiagnosticsError(stderr, ws, err)
		return 1
	}
	if *optIR {
		mod, err = ir.OptimizeModule(mod)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
	}

	resolvedFmt := *targetFmt
	if resolvedFmt == "" && ws != nil && ws.Manifest.Build.Target != "" {
		resolvedFmt = ws.Manifest.Build.Target
	}
	if resolvedFmt == "" {
		resolvedFmt = "ir"
	}

	ext := ".dyc"
	switch resolvedFmt {
	case "ir":
		ext = ".dyc"
	case "vm":
		ext = ".dybc"
	case "wasm":
		ext = ".wasm"
	default:
		fmt.Fprintf(stderr, "unsupported --target %q (expected ir, vm, or wasm)\n", resolvedFmt)
		return 2
	}

	dest := *outPath
	if dest == "" {
		outDir := "build"
		name := mod.Module
		if ws != nil && ws.Manifest.Build.OutDir != "" {
			outDir = filepath.Join(ws.Root, ws.Manifest.Build.OutDir)
		} else if ws != nil {
			outDir = filepath.Join(ws.Root, "build")
		}
		if ws != nil && ws.Manifest.Package.Name != "" {
			name = ws.Manifest.Package.Name
		}
		name = strings.ReplaceAll(name, ".", "-")
		dest = filepath.Join(outDir, name+ext)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}

	switch resolvedFmt {
	case "ir":
		if err := ir.WriteDYC(dest, mod); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintf(stdout, "built %s (schema=%s kind=%s review=%s)\n", dest, mod.Schema, mod.ArtifactKind, shortHash(mod.ReviewSHA256))
	case "vm":
		bm, err := vm.Compile(mod)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		raw, _ := json.MarshalIndent(bm, "", "  ")
		if err := os.WriteFile(dest, append(raw, '\n'), 0o644); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintf(stdout, "built %s (schema=%s chunks=%d)\n", dest, bm.Schema, len(bm.Chunks))
	case "wasm":
		wasmBytes, exports, err := wasm.Compile(mod)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		if err := os.WriteFile(dest, wasmBytes, 0o644); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintf(stdout, "built %s (wasm=1.0 bytes=%d exports=%v)\n", dest, len(wasmBytes), exports)
	}

	if *writeLock && ws != nil {
		lock := buildLockfile(mod, ws)
		lockPath := filepath.Join(ws.Root, "dyadic.lock")
		if err := os.WriteFile(lockPath, []byte(project.RenderLockfile(lock)), 0o644); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
	}
	return 0
}

func cmdTest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON test report")
	if err := parseFlags(fs, args); err != nil {
		return 2
	}
	target := "."
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	ws, _, mod, err := compileTarget(target)
	if err != nil {
		writeDiagnosticsError(stderr, ws, err)
		return 1
	}
	report, runErr := runtime.RunTests(context.Background(), mod, runtime.Options{Stdout: stdout})
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(report)
	} else {
		for _, r := range report.Results {
			if r.Passed {
				fmt.Fprintf(stdout, "PASS %s\n", r.Name)
			} else {
				fmt.Fprintf(stdout, "FAIL %s: %s\n", r.Name, r.Error)
			}
		}
		fmt.Fprintf(stdout, "tests: %d passed, %d failed\n", report.Passed, report.Failed)
	}
	if runErr != nil {
		return 1
	}
	return 0
}

func cmdDisasm(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("disasm", flag.ContinueOnError)
	fs.SetOutput(stderr)
	optIR := fs.Bool("opt", false, "run canonical dyadic.ir/1 optimization pass before bytecode emission")
	if err := parseFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "disasm requires a source path or .dyc artifact")
		return 2
	}
	_, _, mod, err := compileTarget(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if *optIR {
		mod, err = ir.OptimizeModule(mod)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
	}
	bm, err := vm.Compile(mod)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	fmt.Fprint(stdout, vm.Disassemble(bm))
	return 0
}

func cmdRun(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	graphName := fs.String("graph", "", "entrypoint graph or function name")
	sandboxDir := fs.String("sandbox", ".", "sandbox root directory for workspace reads/writes")
	bundleOut := fs.String("bundle", "", "write Black Box dyadic.blackbox.bundle/1 JSON to path")
	traceOut := fs.String("trace", "", "write ExecutionResult trace JSON to path for replay")
	memPath := fs.String("memory", "", "path to persistent scoped memory store JSON")
	ledgerPath := fs.String("ledger", "", "path to durable idempotency ledger JSON")
	idemKey := fs.String("idempotency-key", "", "idempotency cursor key scoped into ledger entries")
	approve := fs.Bool("approve", false, "approve explicit approval gates and ask capabilities")
	allowNet := fs.Bool("net", false, "allow live outbound HTTP on allowlisted capability hosts")
	allowShell := fs.Bool("shell", false, "allow sandboxed shell.exec on allowlisted capability commands")
	useVM := fs.Bool("vm", false, "execute pure entrypoint on dyadic.bc/1 VM instead of tree-walker")
	optIR := fs.Bool("opt", false, "run canonical dyadic.ir/1 optimization pass before execution")
	jsonOut := fs.Bool("json", false, "emit structured JSON result instead of summary text")
	var params paramFlags
	fs.Var(&params, "param", "parameter assignment key=value (repeatable)")
	if err := parseFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "run requires a workspace, source file, .dyc, or .dybc path")
		return 2
	}
	target := fs.Arg(0)

	if strings.HasSuffix(strings.ToLower(target), ".dybc") {
		bm, err := vm.ReadDYBC(target)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		return runVMModule(bm, *graphName, params, *jsonOut, stdout, stderr)
	}

	_, _, mod, err := compileTarget(target)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if *optIR {
		mod, err = ir.OptimizeModule(mod)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
	}

	if *useVM {
		bm, err := vm.Compile(mod)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		entry := *graphName
		if entry == "" {
			entry = mod.Entrypoint
		}
		return runVMModule(bm, entry, params, *jsonOut, stdout, stderr)
	}

	res, err := runtime.Run(context.Background(), mod, *graphName, params, runtime.Options{
		SandboxDir:     *sandboxDir,
		MemoryPath:     *memPath,
		LedgerPath:     *ledgerPath,
		IdempotencyKey: *idemKey,
		Stdout:         stdout,
		AllowNetwork:   *allowNet,
		AllowShell:     *allowShell,
		AutoApprove:    *approve,
	})
	if res != nil && *bundleOut != "" && res.Bundle != nil {
		raw, _ := json.MarshalIndent(res.Bundle, "", "  ")
		raw = append(raw, '\n')
		if wErr := os.WriteFile(*bundleOut, raw, 0o644); wErr != nil {
			fmt.Fprintf(stderr, "write bundle: %v\n", wErr)
			return 1
		}
	}
	if res != nil && *traceOut != "" {
		if wErr := runtime.SaveTrace(*traceOut, res); wErr != nil {
			fmt.Fprintf(stderr, "write trace: %v\n", wErr)
			return 1
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return 0
	}
	if res.Output != nil {
		fmt.Fprintf(stdout, "result: %v\n", res.Output)
	}
	fmt.Fprintf(stdout, "run=%s graph=%s status=%s nodes=%d calls=%d leases=%d cost=%.4fUSD\n",
		res.RunID, res.Graph, res.Status, res.Usage.NodesUsed, res.Usage.CallsUsed, len(res.Leases), res.Usage.CostUsedUSD)
	return 0
}

func runVMModule(bm *vm.BytecodeModule, entry string, params map[string]any, jsonOut bool, stdout, stderr io.Writer) int {
	if entry == "" {
		if _, ok := bm.Chunks["main"]; ok {
			entry = "main"
		} else {
			var topChunks []string
			for name := range bm.Chunks {
				if !strings.HasPrefix(name, "__lambda_") {
					topChunks = append(topChunks, name)
				}
			}
			sort.Strings(topChunks)
			if len(topChunks) == 1 {
				entry = topChunks[0]
			} else if len(topChunks) > 1 {
				fmt.Fprintf(stderr, "bytecode module contains multiple functions %v; specify --graph <name>\n", topChunks)
				return 2
			}
		}
	}
	chunk, ok := bm.Chunks[entry]
	if !ok {
		fmt.Fprintf(stderr, "function %q is not a pure VM entrypoint (run without --vm for workflows)\n", entry)
		return 1
	}
	argVals := make([]any, len(chunk.Params))
	for i, pname := range chunk.Params {
		if params == nil {
			fmt.Fprintf(stderr, "missing parameter %q for VM function %q (pass --param %s=...)\n", pname, entry, pname)
			return 2
		}
		v, exists := params[pname]
		if !exists {
			fmt.Fprintf(stderr, "missing parameter %q for VM function %q (pass --param %s=...)\n", pname, entry, pname)
			return 2
		}
		argVals[i] = v
	}
	val, err := vm.Execute(bm, entry, argVals, 10_000_000)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"schema":   bm.Schema,
			"module":   bm.Module,
			"function": entry,
			"status":   "completed",
			"result":   val,
		})
		return 0
	}
	if val != nil {
		fmt.Fprintf(stdout, "result: %v\n", val)
	}
	fmt.Fprintf(stdout, "vm=%s fn=%s status=completed\n", bm.Module, entry)
	return 0
}

func cmdInspect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output raw IR/bytecode JSON")
	schemaCheck := fs.Bool("schema", false, "validate artifact against canonical schema")
	optIR := fs.Bool("opt", false, "run canonical dyadic.ir/1 optimization pass before inspection")
	if err := parseFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "inspect requires a source path, .dyc, or .dybc artifact")
		return 2
	}
	target := fs.Arg(0)
	if strings.HasSuffix(strings.ToLower(target), ".dybc") {
		bm, err := vm.ReadDYBC(target)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		if *schemaCheck && (bm.Schema != "dyadic.bc/1" || strings.TrimSpace(bm.Module) == "") {
			fmt.Fprintf(stderr, "bytecode schema error: invalid schema %q or empty module\n", bm.Schema)
			return 1
		}
		if *jsonOut {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(bm)
			return 0
		}
		fmt.Fprintf(stdout, "module: %s (schema=%s constants=%d chunks=%d)\n",
			bm.Module, bm.Schema, len(bm.Constants), len(bm.Chunks))
		fmt.Fprint(stdout, vm.Disassemble(bm))
		return 0
	}

	_, _, mod, err := compileTarget(target)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if *optIR {
		mod, err = ir.OptimizeModule(mod)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
	}
	if *schemaCheck {
		if err := interop.ValidateIRSchema(mod); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(mod)
		return 0
	}
	fmt.Fprintf(stdout, "module: %s (%s, entrypoint=%s)\n", mod.Module, mod.ArtifactKind, mod.Entrypoint)
	fmt.Fprintf(stdout, "system: mode=%s audit=%s\n", mod.SystemMode, mod.SystemAudit)
	fmt.Fprintf(stdout, "review_sha256: %s\n", mod.ReviewSHA256)
	fmt.Fprintf(stdout, "capabilities (%d):", len(mod.Capabilities))
	for _, c := range mod.Capabilities {
		fmt.Fprintf(stdout, " %s[%s/%s]", c.Name, c.Effect, c.Risk)
	}
	fmt.Fprintln(stdout)
	for _, g := range mod.Graphs {
		fmt.Fprintf(stdout, "graph %s (nodes=%d review=%s):\n", g.Name, len(g.Nodes), shortHash(g.ReviewSHA256))
		for _, n := range g.Nodes {
			fmt.Fprintf(stdout, "  - %-16s op=%-14s cap=%-14s deps=%v hash=%s\n",
				n.ID, n.Op, n.Capability, n.DependsOn, shortHash(n.ContentHash))
		}
	}
	return 0
}

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	schemaCheck := fs.Bool("schema", false, "validate dyadic.ir/1, dyadic.evidence/1, or Black Box bundle against canonical schema")
	if err := parseFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "verify requires an artifact or Black Box bundle JSON path")
		return 2
	}
	target := fs.Arg(0)
	raw, err := os.ReadFile(target)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}

	if *schemaCheck {
		var hdr struct {
			Schema string `json:"schema"`
			Format string `json:"format"`
		}
		if err := json.Unmarshal(raw, &hdr); err != nil {
			fmt.Fprintf(stderr, "invalid JSON artifact: %v\n", err)
			return 1
		}
		switch hdr.Schema {
		case ir.SchemaVersion:
			mod, err := ir.ReadDYC(target)
			if err != nil {
				fmt.Fprintf(stderr, "FAILED: %v\n", err)
				return 1
			}
			if err := interop.ValidateIRSchema(mod); err != nil {
				fmt.Fprintf(stderr, "FAILED: %v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "VERIFIED ir module=%s graphs=%d review=%s\n", mod.Module, len(mod.Graphs), shortHash(mod.ReviewSHA256))
			return 0
		case "dyadic.evidence/1":
			var ev runtime.EvidenceBundle
			if err := json.Unmarshal(raw, &ev); err != nil {
				fmt.Fprintf(stderr, "invalid JSON evidence: %v\n", err)
				return 1
			}
			if err := interop.ValidateEvidenceSchema(&ev); err != nil {
				fmt.Fprintf(stderr, "FAILED: %v\n", err)
				return 1
			}
			fmt.Fprintf(stdout, "VERIFIED evidence run=%s graph=%s findings=%d\n", ev.RunID, ev.Graph, len(ev.Findings))
			return 0
		}
	}

	var bundle blackbox.Bundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		fmt.Fprintf(stderr, "invalid JSON bundle: %v\n", err)
		return 1
	}
	if err := blackbox.VerifyBundle(&bundle); err != nil {
		fmt.Fprintf(stderr, "FAILED: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "VERIFIED run=%s events=%d checkpoints=%d content=%d head=%s\n",
		bundle.Run.ID, len(bundle.Events), len(bundle.Checkpoints), len(bundle.Content), shortHash(bundle.Manifest.Head.Hash))
	return 0
}

func cmdReplay(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(stderr)
	prevPath := fs.String("prev", "", "previous .dyc or source path")
	tracePath := fs.String("trace", "", "recorded ExecutionResult JSON trace path")
	nextPath := fs.String("next", "", "updated .dyc or source path")
	graphName := fs.String("graph", "", "target graph name")
	execute := fs.Bool("execute", false, "execute replay plan after inspection")
	approve := fs.Bool("approve", false, "approve blocked side-effect nodes")
	sandboxDir := fs.String("sandbox", ".", "sandbox root directory")
	bundleOut := fs.String("bundle", "", "write replayed Black Box bundle JSON")
	var params paramFlags
	fs.Var(&params, "param", "parameter key=value (repeatable)")
	if err := parseFlags(fs, args); err != nil {
		return 2
	}
	if *prevPath == "" || *tracePath == "" || *nextPath == "" {
		fmt.Fprintln(stderr, "replay requires --prev, --trace, and --next")
		return 2
	}
	_, _, prevMod, err := compileTarget(*prevPath)
	if err != nil {
		fmt.Fprintf(stderr, "load --prev: %v\n", err)
		return 1
	}
	trace, err := runtime.LoadTrace(*tracePath)
	if err != nil {
		fmt.Fprintf(stderr, "load --trace: %v\n", err)
		return 1
	}
	_, _, nextMod, err := compileTarget(*nextPath)
	if err != nil {
		fmt.Fprintf(stderr, "load --next: %v\n", err)
		return 1
	}
	plan, err := replay.Plan(prevMod, trace, nextMod, *graphName)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	fmt.Fprintf(stdout, "replay plan graph=%s preserved=%d recheck=%d redo=%d blocked_effect=%d\n",
		plan.Graph, plan.PreservedCount, plan.RecheckCount, plan.RedoCount, plan.BlockedCount)
	for _, n := range plan.Nodes {
		fmt.Fprintf(stdout, "  - %-16s %-15s %s\n", n.ID, n.Action, n.Reason)
	}
	if !*execute {
		return 0
	}
	res, err := replay.Execute(context.Background(), nextMod, *graphName, params, plan, runtime.Options{
		SandboxDir: *sandboxDir,
		Stdout:     stdout,
	}, *approve)
	if res != nil && *bundleOut != "" && res.Bundle != nil {
		raw, _ := json.MarshalIndent(res.Bundle, "", "  ")
		_ = os.WriteFile(*bundleOut, append(raw, '\n'), 0o644)
	}
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	fmt.Fprintf(stdout, "replayed run=%s status=%s calls=%d\n", res.RunID, res.Status, res.Usage.CallsUsed)
	return 0
}

func cmdExportPOG(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("export-pog", flag.ContinueOnError)
	fs.SetOutput(stderr)
	graphName := fs.String("graph", "", "graph name")
	outPath := fs.String("o", "", "output JSON file (defaults to stdout)")
	submitURL := fs.String("submit", "", "submit exported plan to Dyadic Server endpoint (/v1/pog)")
	token := fs.String("token", "", "bearer token for --submit (defaults to DYADIC_SERVER_TOKEN)")
	var params paramFlags
	fs.Var(&params, "param", "parameter key=value (repeatable)")
	if err := parseFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "export-pog requires a source path or .dyc artifact")
		return 2
	}
	_, _, mod, err := compileTarget(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	plan, err := interop.ExportPOG(mod, *graphName, params)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if *submitURL != "" {
		bearer := *token
		if bearer == "" {
			bearer = os.Getenv("DYADIC_SERVER_TOKEN")
		}
		resp, err := interop.SubmitPOG(context.Background(), *submitURL, bearer, plan)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		rawResp, _ := json.MarshalIndent(resp, "", "  ")
		_, _ = stdout.Write(append(rawResp, '\n'))
		return 0
	}
	raw, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	raw = append(raw, '\n')
	if *outPath != "" {
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		return 0
	}
	_, _ = stdout.Write(raw)
	return 0
}

func cmdMatrixCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("matrix-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := parseFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "matrix-check requires a source path or .dyc artifact")
		return 2
	}
	_, _, mod, err := compileTarget(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	pure, rejected := interop.CheckMatrixSubset(mod)
	fmt.Fprintf(stdout, "pure matrix functions (%d): %v\n", len(pure), pure)
	for _, msg := range rejected {
		fmt.Fprintf(stdout, "non-matrix: %s\n", msg)
	}
	return 0
}

func cmdMatrixExport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("matrix-export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("o", "", "output Matrix .dm path (defaults to stdout)")
	if err := parseFlags(fs, args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "matrix-export requires a source path or .dyc artifact")
		return 2
	}
	_, _, mod, err := compileTarget(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	dm, err := interop.ExportMatrixDM(mod)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if *outPath != "" {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		if err := os.WriteFile(*outPath, []byte(dm), 0o644); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		fmt.Fprintf(stdout, "exported %s\n", *outPath)
		return 0
	}
	_, _ = io.WriteString(stdout, dm)
	return 0
}

func cmdFmt(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fmt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	checkOnly := fs.Bool("check", false, "exit non-zero if any file needs formatting")
	if err := parseFlags(fs, args); err != nil {
		return 2
	}
	target := "."
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	ws, err := project.Load(target)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	changed := 0
	for _, sf := range ws.Files {
		formatted, err := format.Source(sf.RelPath, sf.Content)
		if err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
		if formatted != sf.Content {
			changed++
			if *checkOnly {
				fmt.Fprintf(stdout, "needs formatting: %s\n", sf.RelPath)
				continue
			}
			if err := os.WriteFile(sf.Path, []byte(formatted), 0o644); err != nil {
				fmt.Fprintln(stderr, err.Error())
				return 1
			}
			fmt.Fprintf(stdout, "formatted %s\n", sf.RelPath)
		}
	}
	if *checkOnly && changed > 0 {
		return 1
	}
	return 0
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := parseFlags(fs, args); err != nil {
		return 2
	}
	dir := "."
	if fs.NArg() > 0 {
		dir = fs.Arg(0)
	}
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	name := filepath.Base(dir)
	if abs, err := filepath.Abs(dir); err == nil {
		name = filepath.Base(abs)
	}
	toml := fmt.Sprintf("[package]\nname = %q\nversion = \"0.1.0\"\nentrypoint = \"main\"\nlicense = \"Apache-2.0\"\n\n[build]\ntarget = \"ir\"\nout_dir = \"build\"\nstrict = true\nmax_nodes = 64\n", name)
	mainDy := fmt.Sprintf("module %s.main\n\ncap Console {\n  effect io.write\n  risk safe\n}\n\nworkflow main() -> Str with [Console] {\n  io.print(\"Hello from Dyadic\")\n  \"ok\"\n}\n", sanitizeModName(name))
	lock := project.RenderLockfile(&project.Lockfile{Schema: 1})

	_ = os.WriteFile(filepath.Join(dir, "dyadic.toml"), []byte(toml), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "dyadic.lock"), []byte(lock), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "src", "main.dy"), []byte(mainDy), 0o644)
	fmt.Fprintf(stdout, "initialized Dyadic workspace in %s\n", dir)
	return 0
}

func buildLockfile(mod *ir.IRModule, ws *project.Workspace) *project.Lockfile {
	lf := &project.Lockfile{Schema: 1}
	caps := make([]string, 0, len(mod.Capabilities))
	for _, c := range mod.Capabilities {
		caps = append(caps, c.Name)
	}
	sort.Strings(caps)
	lf.Packages = append(lf.Packages, project.LockEntry{
		Name:    ws.Manifest.Package.Name,
		Version: ws.Manifest.Package.Version,
		Source:  "workspace",
		Rev:     "local",
		SHA256:  mod.SourceSHA256,
		Caps:    caps,
	})
	return lf
}

func sanitizeModName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "app"
	}
	return b.String()
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
