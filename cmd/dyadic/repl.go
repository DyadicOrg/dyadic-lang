package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/runtime"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
	"github.com/DyadicOrg/dyadic-lang/internal/vm"
	"github.com/DyadicOrg/dyadic-lang/std"
)

type replSession struct {
	imports    []string
	decls      []string
	stmts      []string
	sandboxDir string
	memPath    string
	out        io.Writer
	errOut     io.Writer
}

func cmdREPL(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("repl", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sandboxDir := fs.String("sandbox", ".", "sandbox root directory for interactive workspace calls")
	memPath := fs.String("memory", "", "path to persistent scoped memory store JSON")
	if err := parseFlags(fs, args); err != nil {
		return 2
	}
	return runREPL(stdin, stdout, stderr, *sandboxDir, *memPath)
}

func runREPL(in io.Reader, out, errOut io.Writer, sandboxDir, memPath string) int {
	if in == nil {
		in = strings.NewReader("")
	}
	if sandboxDir == "" {
		sandboxDir = "."
	}
	if memPath == "" {
		tmpMem := filepath.Join(os.TempDir(), "dyadic-repl-memory.json")
		memPath = tmpMem
	}

	sess := &replSession{
		sandboxDir: sandboxDir,
		memPath:    memPath,
		out:        out,
		errOut:     errOut,
	}

	fmt.Fprintln(out, "Dyadic interactive REPL (:help for commands, :quit to exit)")

	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var buf strings.Builder
	for {
		if buf.Len() == 0 {
			fmt.Fprint(out, "dyadic> ")
		} else {
			fmt.Fprint(out, "... ")
		}
		if !scanner.Scan() {
			if buf.Len() > 0 {
				sess.evalChunk(buf.String())
			}
			break
		}
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if buf.Len() == 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
				continue
			}
			if strings.HasPrefix(trimmed, ":") {
				if done := sess.handleCommand(trimmed); done {
					return 0
				}
				continue
			}
		}

		if buf.Len() > 0 {
			buf.WriteByte('\n')
		}
		buf.WriteString(line)

		if delimiterDepth(buf.String()) > 0 {
			continue
		}
		chunk := buf.String()
		buf.Reset()
		sess.evalChunk(chunk)
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintf(errOut, "repl read error: %v\n", err)
		return 1
	}
	return 0
}

func (s *replSession) handleCommand(cmd string) bool {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return false
	}
	op := fields[0]
	arg := strings.TrimSpace(strings.TrimPrefix(cmd, op))

	switch op {
	case ":q", ":quit", ":exit":
		return true
	case ":help", ":h":
		fmt.Fprintln(s.out, "Commands:")
		fmt.Fprintln(s.out, "  :type <expr>   Show static inferred Dyadic type")
		fmt.Fprintln(s.out, "  :ir [expr]     Compile session to canonical dyadic.ir/1 JSON")
		fmt.Fprintln(s.out, "  :bc [expr]     Compile pure session functions and disassemble dyadic.bc/1")
		fmt.Fprintln(s.out, "  :reset         Clear declarations and bound variables")
		fmt.Fprintln(s.out, "  :quit          Exit the REPL")
		return false
	case ":reset":
		s.imports = nil
		s.decls = nil
		s.stmts = nil
		fmt.Fprintln(s.out, "session cleared")
		return false
	case ":type":
		if arg == "" {
			fmt.Fprintln(s.errOut, "usage: :type <expr>")
			return false
		}
		prog, _, evalFn, err := s.buildSession(arg, false)
		if err != nil {
			fmt.Fprintln(s.errOut, err.Error())
			return false
		}
		if evalFn != nil && len(evalFn.Body) > 0 {
			if es, ok := evalFn.Body[len(evalFn.Body)-1].(*ast.ExprStmt); ok {
				if t, found := prog.ExprTypes[es.Expr]; found {
					fmt.Fprintln(s.out, t.String())
					return false
				}
			}
		}
		fmt.Fprintln(s.out, "Any")
		return false
	case ":ir":
		_, mod, _, err := s.buildSession(arg, false)
		if err != nil {
			fmt.Fprintln(s.errOut, err.Error())
			return false
		}
		raw, err := json.MarshalIndent(mod, "", "  ")
		if err != nil {
			fmt.Fprintln(s.errOut, err.Error())
			return false
		}
		fmt.Fprintln(s.out, string(raw))
		return false
	case ":bc":
		_, mod, _, err := s.buildSession(arg, false)
		if err != nil {
			fmt.Fprintln(s.errOut, err.Error())
			return false
		}
		bm, err := vm.Compile(mod)
		if err != nil {
			fmt.Fprintln(s.errOut, err.Error())
			return false
		}
		fmt.Fprint(s.out, vm.Disassemble(bm))
		return false
	default:
		fmt.Fprintf(s.errOut, "unknown command %q (:help for commands)\n", op)
		return false
	}
}

func (s *replSession) evalChunk(chunk string) {
	trimmed := strings.TrimSpace(chunk)
	if trimmed == "" {
		return
	}

	if strings.HasPrefix(trimmed, "import ") {
		s.imports = append(s.imports, trimmed)
		if _, _, _, err := s.buildSession("", false); err != nil {
			s.imports = s.imports[:len(s.imports)-1]
			fmt.Fprintln(s.errOut, err.Error())
			return
		}
		fmt.Fprintf(s.out, "imported %s\n", strings.TrimSpace(strings.TrimPrefix(trimmed, "import ")))
		return
	}

	if isTopLevelDecl(trimmed) {
		s.decls = append(s.decls, chunk)
		if _, _, _, err := s.buildSession("", false); err != nil {
			s.decls = s.decls[:len(s.decls)-1]
			fmt.Fprintln(s.errOut, err.Error())
			return
		}
		fmt.Fprintln(s.out, "defined")
		return
	}

	if name, ok := isBindingStmt(trimmed); ok {
		s.stmts = append(s.stmts, trimmed)
		_, mod, _, err := s.buildSession(name, true)
		if err != nil {
			s.stmts = s.stmts[:len(s.stmts)-1]
			fmt.Fprintln(s.errOut, err.Error())
			return
		}
		res, err := s.runEval(mod)
		if err != nil {
			s.stmts = s.stmts[:len(s.stmts)-1]
			fmt.Fprintln(s.errOut, err.Error())
			return
		}
		fmt.Fprintf(s.out, "%s = %s\n", name, formatREPLValue(res.Output))
		return
	}

	_, mod, _, err := s.buildSession(trimmed, true)
	if err != nil {
		fmt.Fprintln(s.errOut, err.Error())
		return
	}
	res, err := s.runEval(mod)
	if err != nil {
		fmt.Fprintln(s.errOut, err.Error())
		return
	}
	if res.Output != nil {
		fmt.Fprintln(s.out, formatREPLValue(res.Output))
	}
}

func (s *replSession) runEval(mod *ir.IRModule) (*runtime.ExecutionResult, error) {
	return runtime.Run(context.Background(), mod, "__repl_eval", nil, runtime.Options{
		SandboxDir:  s.sandboxDir,
		MemoryPath:  s.memPath,
		Stdout:      s.out,
		AutoApprove: true,
	})
}

func (s *replSession) buildSession(evalExpr string, effectfulHint bool) (*types.Program, *ir.IRModule, *ast.FuncDecl, error) {
	capNames := s.collectCapNames()
	needEffect := effectfulHint || len(capNames) > 0 || looksEffectful(s.stmts, evalExpr)

	var src strings.Builder
	src.WriteString("module repl.session\n\n")
	for _, imp := range s.imports {
		src.WriteString(imp)
		src.WriteByte('\n')
	}
	for _, decl := range s.decls {
		src.WriteString(decl)
		src.WriteString("\n\n")
	}

	hasEvalFn := evalExpr != "" || len(s.stmts) > 0
	if hasEvalFn {
		if needEffect {
			if len(capNames) > 0 {
				src.WriteString(fmt.Sprintf("workflow __repl_eval() -> Any with [%s] {\n", strings.Join(capNames, ", ")))
			} else {
				src.WriteString("workflow __repl_eval() -> Any {\n")
			}
		} else {
			src.WriteString("fn __repl_eval() -> Any {\n")
		}
		for _, st := range s.stmts {
			src.WriteString("  ")
			src.WriteString(st)
			src.WriteByte('\n')
		}
		if evalExpr != "" {
			src.WriteString("  ")
			src.WriteString(evalExpr)
			src.WriteByte('\n')
		} else {
			src.WriteString("  true\n")
		}
		src.WriteString("}\n")
	}

	mf, err := parser.ParseFile("repl_session.dy", project.KindSource, src.String())
	if err != nil {
		return nil, nil, nil, err
	}
	files := []*ast.ModuleFile{mf}
	files = appendImportedStd(files)

	prog, err := types.Check(nil, files)
	if err != nil {
		return nil, nil, nil, err
	}
	mod, err := ir.Compile(prog)
	if err != nil {
		return nil, nil, nil, err
	}

	var evalFn *ast.FuncDecl
	for _, decl := range mf.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name == "__repl_eval" {
			evalFn = fn
			break
		}
	}
	return prog, mod, evalFn, nil
}

func (s *replSession) collectCapNames() []string {
	var parsedCaps []string
	for _, d := range s.decls {
		fields := strings.Fields(strings.TrimSpace(d))
		if len(fields) >= 2 && fields[0] == "cap" {
			parsedCaps = append(parsedCaps, strings.TrimSuffix(fields[1], "{"))
		} else if len(fields) >= 3 && fields[0] == "pub" && fields[1] == "cap" {
			parsedCaps = append(parsedCaps, strings.TrimSuffix(fields[2], "{"))
		}
	}
	sort.Strings(parsedCaps)
	return parsedCaps
}

func appendImportedStd(files []*ast.ModuleFile) []*ast.ModuleFile {
	builtins := std.BuiltinModules()
	loaded := make(map[string]bool)
	for i := 0; i < len(files); i++ {
		for _, imp := range files[i].Imports {
			if loaded[imp.Path] {
				continue
			}
			b, ok := builtins[imp.Path]
			if !ok {
				continue
			}
			loaded[imp.Path] = true
			kind, err := project.ValidateExtension(b.Path)
			if err != nil {
				continue
			}
			mf, err := parser.ParseFile(b.Path, kind, b.Content)
			if err != nil {
				continue
			}
			files = append(files, mf)
		}
	}
	return files
}

func isTopLevelDecl(s string) bool {
	prefixes := []string{
		"pub ", "fn ", "fx ", "workflow ", "type ", "enum ",
		"cap ", "role ", "budget ", "agent ", "policy ", "system ",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func isBindingStmt(s string) (string, bool) {
	if strings.HasPrefix(s, "let ") {
		rest := strings.TrimSpace(strings.TrimPrefix(s, "let "))
		for i, r := range rest {
			if r == ':' || r == '=' || r == ' ' || r == '\t' {
				return rest[:i], i > 0
			}
		}
		return "", false
	}
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return "", false
	}
	if eq+1 < len(s) && (s[eq+1] == '=' || s[eq+1] == '>') {
		return "", false
	}
	lhs := strings.TrimSpace(s[:eq])
	if lhs == "" || strings.ContainsAny(lhs, " \t.!<>+-*/%()[]{}") {
		return "", false
	}
	return lhs, true
}

func looksEffectful(stmts []string, expr string) bool {
	joined := strings.Join(stmts, "\n") + "\n" + expr
	for _, kw := range []string{"io.", "fs.", "workspace.", "net.", "memory.", "shell.", "agent.run", "require approval"} {
		if strings.Contains(joined, kw) {
			return true
		}
	}
	return false
}

func delimiterDepth(s string) int {
	depth := 0
	inStr := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '(', '[':
			depth++
		case '}', ')', ']':
			depth--
		}
	}
	return depth
}

func formatREPLValue(v any) string {
	switch x := v.(type) {
	case string:
		return fmt.Sprintf("%q", x)
	case int64, int, float64, bool:
		return fmt.Sprintf("%v", x)
	case runtime.EnumValue:
		if len(x.Args) == 0 {
			return x.Enum + "." + x.Variant
		}
		parts := make([]string, len(x.Args))
		for i, a := range x.Args {
			parts[i] = formatREPLValue(a)
		}
		return fmt.Sprintf("%s.%s(%s)", x.Enum, x.Variant, strings.Join(parts, ", "))
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Sprintf("%v", v)
		}
		return string(b)
	}
}
