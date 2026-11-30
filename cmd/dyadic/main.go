// Command dyadic compiles, checks, runs, verifies, and inspects Dyadic programs and workflows.
package main

import (
	"context"
	"encoding/json"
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
	"github.com/DyadicOrg/dyadic-lang/internal/interop"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/lsp"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/replay"
	"github.com/DyadicOrg/dyadic-lang/internal/runtime"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
)

const versionString = "dyadic 0.1.0 (ir=dyadic.ir/1 bundle=dyadic.blackbox.bundle/1)"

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
		fmt.Fprintln(stdout, versionString)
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
	case "lsp":
		if err := lsp.NewServer().Serve(stdin, stdout); err != nil {
			fmt.Fprintf(stderr, "lsp error: %v\n", err)
			return 1
		}
		return 0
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
	fmt.Fprintln(w, "  build         Compile workspace to a dyadic.ir/1 .dyc artifact")
	fmt.Fprintln(w, "  run           Execute a workspace, source file, or compiled .dyc artifact")
	fmt.Fprintln(w, "  inspect       Print IR graphs, capabilities, roles, budgets, and review hash")
	fmt.Fprintln(w, "  verify        Cryptographically verify a dyadic.blackbox.bundle/1 JSON file")
	fmt.Fprintln(w, "  replay        Diff prior IR and recorded trace against updated IR and replay safely")
	fmt.Fprintln(w, "  export-pog    Export an IR graph as a Dyadic Server /v1/pog JSON plan")
	fmt.Fprintln(w, "  matrix-check  Inspect functions compatible with pure deterministic Matrix (.dm)")
	fmt.Fprintln(w, "  lsp           Run Language Server Protocol over stdio")
	fmt.Fprintln(w, "  fmt           Format Dyadic source files consistently")
	fmt.Fprintln(w, "  init          Scaffold a new Dyadic project")
	fmt.Fprintln(w, "  version       Show toolchain and schema versions")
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
	for _, sf := range ws.Files {
		mf, err := parser.ParseFile(sf.RelPath, sf.Kind, sf.Content)
		if err != nil {
			return ws, nil, nil, err
		}
		parsed = append(parsed, mf)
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

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON summary")
	if err := fs.Parse(args); err != nil {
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
			fmt.Fprintln(stderr, err.Error())
		}
		return 1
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
	fmt.Fprintf(stdout, "ok module=%s files=%d graphs=%d caps=%d review=%s\n",
		mod.Module, fileCount, len(mod.Graphs), len(mod.Capabilities), shortHash(mod.ReviewSHA256))
	return 0
}

func cmdBuild(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("o", "", "output .dyc path")
	writeLock := fs.Bool("lock", false, "write updated dyadic.lock")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	target := "."
	if fs.NArg() > 0 {
		target = fs.Arg(0)
	}
	ws, _, mod, err := compileTarget(target)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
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
		dest = filepath.Join(outDir, name+".dyc")
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if err := ir.WriteDYC(dest, mod); err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	if *writeLock && ws != nil {
		lock := buildLockfile(mod, ws)
		lockPath := filepath.Join(ws.Root, "dyadic.lock")
		if err := os.WriteFile(lockPath, []byte(project.RenderLockfile(lock)), 0o644); err != nil {
			fmt.Fprintln(stderr, err.Error())
			return 1
		}
	}
	fmt.Fprintf(stdout, "built %s (schema=%s kind=%s review=%s)\n", dest, mod.Schema, mod.ArtifactKind, shortHash(mod.ReviewSHA256))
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
	approve := fs.Bool("approve", false, "approve explicit approval gates and ask capabilities")
	allowNet := fs.Bool("net", false, "allow live outbound HTTP on allowlisted capability hosts")
	jsonOut := fs.Bool("json", false, "emit structured JSON result instead of summary text")
	var params paramFlags
	fs.Var(&params, "param", "parameter assignment key=value (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "run requires a workspace, source file, or .dyc path")
		return 2
	}
	target := fs.Arg(0)
	_, _, mod, err := compileTarget(target)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}
	res, err := runtime.Run(context.Background(), mod, *graphName, params, runtime.Options{
		SandboxDir:   *sandboxDir,
		MemoryPath:   *memPath,
		Stdout:       stdout,
		AllowNetwork: *allowNet,
		AutoApprove:  *approve,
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

func cmdInspect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output raw dyadic.ir/1 JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "inspect requires a source path or .dyc artifact")
		return 2
	}
	_, _, mod, err := compileTarget(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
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
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "verify requires a Black Box bundle JSON path")
		return 2
	}
	raw, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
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
	if err := fs.Parse(args); err != nil {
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
	var params paramFlags
	fs.Var(&params, "param", "parameter key=value (repeatable)")
	if err := fs.Parse(args); err != nil {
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
	if err := fs.Parse(args); err != nil {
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

func cmdFmt(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fmt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	checkOnly := fs.Bool("check", false, "exit non-zero if any file needs formatting")
	if err := fs.Parse(args); err != nil {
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
		formatted := formatSource(sf.Content)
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

func formatSource(src string) string {
	norm := strings.ReplaceAll(src, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	out := make([]string, len(lines))
	for i, ln := range lines {
		out[i] = strings.TrimRight(ln, " \t")
	}
	return strings.Join(out, "\n") + "\n"
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	dir := "."
	if len(args) > 0 {
		dir = args[0]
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
