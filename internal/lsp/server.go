// Package lsp implements a Content-Length framed Language Server Protocol server over stdio
// providing live diagnostics, document symbols, and hover metadata for Dyadic files.
package lsp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/lexer"
	"github.com/DyadicOrg/dyadic-lang/internal/parser"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
	"github.com/DyadicOrg/dyadic-lang/std"
)

type docState struct {
	URI     string
	Path    string
	Text    string
	Module  *ast.ModuleFile
	Program *types.Program
}

type Server struct {
	docs    map[string]*docState
	closing bool
}

func NewServer() *Server {
	return &Server{
		docs: make(map[string]*docState),
	}
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Serve runs the JSON-RPC stdio message loop until EOF or exit.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	reader := bufio.NewReader(in)
	for {
		payload, err := readFrame(reader)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		var req rpcMessage
		if err := json.Unmarshal(payload, &req); err != nil {
			continue
		}
		resp, notify, exit := s.handle(req)
		if resp != nil {
			if err := writeFrame(out, resp); err != nil {
				return err
			}
		}
		for _, n := range notify {
			if err := writeFrame(out, n); err != nil {
				return err
			}
		}
		if exit {
			return nil
		}
	}
}

func (s *Server) handle(req rpcMessage) (*rpcMessage, []*rpcMessage, bool) {
	switch req.Method {
	case "initialize":
		return &rpcMessage{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"capabilities": map[string]any{
					"textDocumentSync":       1,
					"hoverProvider":          true,
					"definitionProvider":     true,
					"documentSymbolProvider": true,
					"completionProvider": map[string]any{
						"triggerCharacters": []string{".", ":"},
					},
				},
				"serverInfo": map[string]any{
					"name":    "dyadic-lsp",
					"version": "0.1.0",
				},
			},
		}, nil, false

	case "initialized":
		return nil, nil, false

	case "shutdown":
		s.closing = true
		return &rpcMessage{JSONRPC: "2.0", ID: req.ID, Result: nil}, nil, false

	case "exit":
		return nil, nil, true

	case "textDocument/didOpen":
		var p struct {
			TextDocument struct {
				URI  string `json:"uri"`
				Text string `json:"text"`
			} `json:"textDocument"`
		}
		if json.Unmarshal(req.Params, &p) == nil {
			diag := s.updateDocument(p.TextDocument.URI, p.TextDocument.Text)
			return nil, []*rpcMessage{diag}, false
		}

	case "textDocument/didChange":
		var p struct {
			TextDocument struct {
				URI string `json:"uri"`
			} `json:"textDocument"`
			ContentChanges []struct {
				Text string `json:"text"`
			} `json:"contentChanges"`
		}
		if json.Unmarshal(req.Params, &p) == nil && len(p.ContentChanges) > 0 {
			latest := p.ContentChanges[len(p.ContentChanges)-1].Text
			diag := s.updateDocument(p.TextDocument.URI, latest)
			return nil, []*rpcMessage{diag}, false
		}

	case "textDocument/didSave":
		var p struct {
			TextDocument struct {
				URI string `json:"uri"`
			} `json:"textDocument"`
			Text string `json:"text"`
		}
		if json.Unmarshal(req.Params, &p) == nil {
			txt := p.Text
			if txt == "" {
				if raw, err := os.ReadFile(uriToPath(p.TextDocument.URI)); err == nil {
					txt = string(raw)
				}
			}
			if txt != "" {
				diag := s.updateDocument(p.TextDocument.URI, txt)
				return nil, []*rpcMessage{diag}, false
			}
		}

	case "textDocument/didClose":
		var p struct {
			TextDocument struct {
				URI string `json:"uri"`
			} `json:"textDocument"`
		}
		if json.Unmarshal(req.Params, &p) == nil {
			delete(s.docs, p.TextDocument.URI)
			rawClear, _ := json.Marshal(map[string]any{
				"uri":         p.TextDocument.URI,
				"diagnostics": []any{},
			})
			clear := &rpcMessage{
				JSONRPC: "2.0",
				Method:  "textDocument/publishDiagnostics",
				Params:  json.RawMessage(rawClear),
			}
			return nil, []*rpcMessage{clear}, false
		}

	case "textDocument/documentSymbol":
		var p struct {
			TextDocument struct {
				URI string `json:"uri"`
			} `json:"textDocument"`
		}
		_ = json.Unmarshal(req.Params, &p)
		return &rpcMessage{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  s.documentSymbols(p.TextDocument.URI),
		}, nil, false

	case "textDocument/hover":
		var p struct {
			TextDocument struct {
				URI string `json:"uri"`
			} `json:"textDocument"`
			Position struct {
				Line      int `json:"line"`
				Character int `json:"character"`
			} `json:"position"`
		}
		_ = json.Unmarshal(req.Params, &p)
		return &rpcMessage{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  s.hover(p.TextDocument.URI, p.Position.Line, p.Position.Character),
		}, nil, false

	case "textDocument/definition":
		var p struct {
			TextDocument struct {
				URI string `json:"uri"`
			} `json:"textDocument"`
			Position struct {
				Line      int `json:"line"`
				Character int `json:"character"`
			} `json:"position"`
		}
		_ = json.Unmarshal(req.Params, &p)
		return &rpcMessage{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  s.definition(p.TextDocument.URI, p.Position.Line, p.Position.Character),
		}, nil, false

	case "textDocument/completion":
		var p struct {
			TextDocument struct {
				URI string `json:"uri"`
			} `json:"textDocument"`
			Position *struct {
				Line      int `json:"line"`
				Character int `json:"character"`
			} `json:"position"`
		}
		_ = json.Unmarshal(req.Params, &p)
		line, char := -1, -1
		if p.Position != nil {
			line, char = p.Position.Line, p.Position.Character
		}
		return &rpcMessage{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  s.completions(p.TextDocument.URI, line, char),
		}, nil, false
	}

	if len(req.ID) > 0 {
		return &rpcMessage{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not supported: " + req.Method},
		}, nil, false
	}
	return nil, nil, false
}

func (s *Server) updateDocument(uri, text string) *rpcMessage {
	path := uriToPath(uri)
	cleanTarget := filepath.Clean(path)
	doc := &docState{URI: uri, Path: cleanTarget, Text: text}
	s.docs[uri] = doc

	diags := make([]map[string]any, 0)
	kind, err := project.ValidateExtension(cleanTarget)
	if err != nil {
		diags = append(diags, toLSPDiagnostic(lexer.Span{Line: 1, Col: 1, Length: 1}, err.Error()))
	} else {
		mf, parseErr := parser.ParseFile(cleanTarget, kind, text)
		if parseErr != nil {
			diags = append(diags, toLSPDiagnostic(extractSpanFromMessage(parseErr.Error()), parseErr.Error()))
		} else {
			doc.Module = mf
			allFiles := s.collectWorkspaceFiles(cleanTarget, mf)
			prog, checkErr := types.Check(nil, allFiles)
			doc.Program = prog
			if checkErr != nil && prog != nil {
				for _, d := range prog.Diagnostics {
					if d.Span.File == "" || filepath.Clean(d.Span.File) == cleanTarget {
						diags = append(diags, toLSPDiagnostic(d.Span, d.Message))
					}
				}
			}
		}
	}

	rawParams, _ := json.Marshal(map[string]any{
		"uri":         uri,
		"diagnostics": diags,
	})
	return &rpcMessage{
		JSONRPC: "2.0",
		Method:  "textDocument/publishDiagnostics",
		Params:  json.RawMessage(rawParams),
	}
}

func (s *Server) collectWorkspaceFiles(activePath string, activeMF *ast.ModuleFile) []*ast.ModuleFile {
	var all []*ast.ModuleFile
	seenPaths := map[string]bool{activePath: true}

	if root := findWorkspaceRoot(filepath.Dir(activePath)); root != "" {
		if ws, err := project.Load(root); err == nil {
			for _, sf := range ws.Files {
				clean := filepath.Clean(sf.Path)
				if seenPaths[clean] {
					continue
				}
				seenPaths[clean] = true
				content := sf.Content
				for _, openDoc := range s.docs {
					if filepath.Clean(openDoc.Path) == clean {
						content = openDoc.Text
						break
					}
				}
				if parsed, err := parser.ParseFile(clean, sf.Kind, content); err == nil {
					all = append(all, parsed)
				}
			}
		}
	}
	all = append(all, activeMF)

	// Append embedded std.* modules matching workspace imports.
	builtins := std.BuiltinModules()
	loadedStd := map[string]bool{}
	for _, f := range all {
		for _, imp := range f.Imports {
			if loadedStd[imp.Path] {
				continue
			}
			if b, ok := builtins[imp.Path]; ok {
				loadedStd[imp.Path] = true
				kind, _ := project.ValidateExtension(b.Path)
				if parsed, err := parser.ParseFile(b.Path, kind, b.Content); err == nil {
					all = append(all, parsed)
				}
			}
		}
	}
	return all
}

func findWorkspaceRoot(startDir string) string {
	dir := startDir
	for {
		if dir == "" || dir == "." {
			return ""
		}
		if _, err := os.Stat(filepath.Join(dir, "dyadic.toml")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func (s *Server) definition(uri string, line, char int) any {
	doc, ok := s.docs[uri]
	if !ok || doc.Program == nil {
		return nil
	}
	word := wordAt(doc.Text, line, char)
	if word == "" {
		return nil
	}
	dotted := dottedAt(doc.Text, line, char)
	var span *lexer.Span
	if d, ok := doc.Program.Caps[word]; ok {
		span = &d.Span
	} else if d := findFuncForLSP(doc.Program, word, dotted); d != nil {
		span = &d.Span
	} else if d, ok := doc.Program.Roles[word]; ok {
		span = &d.Span
	} else if d, ok := doc.Program.Agents[word]; ok {
		span = &d.Span
	} else if d, ok := doc.Program.Types[word]; ok {
		span = &d.Span
	} else if d, ok := doc.Program.Enums[word]; ok {
		span = &d.Span
	} else if dot := strings.IndexByte(dotted, '.'); dot > 0 {
		enumName := dotted[:dot]
		if ed, ok := doc.Program.Enums[enumName]; ok {
			span = &ed.Span
		}
	}
	if span == nil {
		if sp, _ := findLocalSymbolForLSP(doc.Module, doc.Program, word, line); sp != nil {
			span = sp
		}
	}
	if span == nil || span.File == "" {
		return nil
	}
	targetURI := pathToURI(span.File)
	return map[string]any{
		"uri":   targetURI,
		"range": spanToLSPRange(*span),
	}
}

func (s *Server) completions(uri string, line, char int) []map[string]any {
	doc := s.docs[uri]
	if doc != nil && line >= 0 && char >= 0 {
		if recv := receiverBeforeDot(doc.Text, line, char); recv != "" {
			if dotItems := s.dotCompletions(doc, recv, line); len(dotItems) > 0 {
				return dotItems
			}
		}
	}
	items := []map[string]any{
		{"label": "workflow", "kind": 14},
		{"label": "fn", "kind": 14},
		{"label": "fx", "kind": 14},
		{"label": "speculatable", "kind": 14},
		{"label": "while", "kind": 14},
		{"label": "break", "kind": 14},
		{"label": "continue", "kind": 14},
		{"label": "when", "kind": 14},
		{"label": "cap", "kind": 14},
		{"label": "role", "kind": 14},
		{"label": "agent", "kind": 14},
		{"label": "verify", "kind": 3},
		{"label": "require approval", "kind": 15},
		{"label": "Option", "kind": 13},
		{"label": "Result", "kind": 13},
		{"label": "io.print", "kind": 3},
		{"label": "net.fetch", "kind": 3},
		{"label": "net.search", "kind": 3},
		{"label": "fs.read", "kind": 3},
		{"label": "fs.write", "kind": 3},
		{"label": "fs.exists", "kind": 3},
		{"label": "fs.list", "kind": 3},
		{"label": "workspace.patch", "kind": 3},
		{"label": "workspace.read_lines", "kind": 3},
		{"label": "memory.read", "kind": 3},
		{"label": "memory.write", "kind": 3},
		{"label": "memory.list", "kind": 3},
		{"label": "shell.exec", "kind": 3},
		{"label": "agent.run", "kind": 3},
		{"label": "map", "kind": 3},
		{"label": "filter", "kind": 3},
		{"label": "fold", "kind": 3},
		{"label": "split", "kind": 3},
		{"label": "join", "kind": 3},
		{"label": "trim", "kind": 3},
		{"label": "replace", "kind": 3},
		{"label": "keys", "kind": 3},
		{"label": "has_key", "kind": 3},
		{"label": "sha256", "kind": 3},
		{"label": "json_encode", "kind": 3},
		{"label": "json_decode", "kind": 3},
	}
	if doc, ok := s.docs[uri]; ok && doc.Program != nil {
		for name := range doc.Program.Functions {
			items = append(items, map[string]any{"label": name, "kind": 3})
		}
		for name := range doc.Program.Caps {
			items = append(items, map[string]any{"label": name, "kind": 7})
		}
		for name := range doc.Program.Types {
			items = append(items, map[string]any{"label": name, "kind": 22})
		}
		for name := range doc.Program.Enums {
			items = append(items, map[string]any{"label": name, "kind": 13})
		}
	}
	return items
}

func receiverBeforeDot(text string, line, char int) string {
	lines := strings.Split(text, "\n")
	if line < 0 || line >= len(lines) {
		return ""
	}
	ln := lines[line]
	if char > len(ln) {
		char = len(ln)
	}
	if char <= 0 {
		return ""
	}
	sub := ln[:char]
	dotIdx := strings.LastIndexByte(sub, '.')
	if dotIdx <= 0 {
		return ""
	}
	// Only complete receiver.prefix where prefix is identifier chars.
	for i := dotIdx + 1; i < len(sub); i++ {
		c := sub[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return ""
		}
	}
	end := dotIdx
	start := end
	for start > 0 {
		c := sub[start-1]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			break
		}
		start--
	}
	return sub[start:end]
}

func (s *Server) dotCompletions(doc *docState, recv string, line int) []map[string]any {
	if doc.Program == nil {
		return nil
	}
	var items []map[string]any
	seen := map[string]bool{}
	add := func(label string, kind int, detail string) {
		if label == "" || seen[label] {
			return
		}
		seen[label] = true
		items = append(items, map[string]any{"label": label, "kind": kind, "detail": detail})
	}
	if ed, ok := doc.Program.Enums[recv]; ok {
		for _, v := range ed.Variants {
			add(v.Name, 20, ed.Name+"."+v.Name)
		}
	}
	for qname, fn := range doc.Program.QualifiedFunctions {
		dot := strings.LastIndexByte(qname, '.')
		if dot <= 0 {
			continue
		}
		mod := qname[:dot]
		fname := qname[dot+1:]
		if mod == recv || strings.HasSuffix(mod, "."+recv) {
			add(fname, 3, "fn "+fn.Name+" -> "+fn.ReturnType.Name)
		}
	}
	if _, typStr := findLocalSymbolForLSP(doc.Module, doc.Program, recv, line); typStr != "" {
		baseType := typStr
		if idx := strings.IndexByte(baseType, '<'); idx >= 0 {
			baseType = baseType[:idx]
		}
		if td, ok := doc.Program.Types[baseType]; ok {
			for _, f := range td.Alias.Fields {
				add(f.Name, 5, td.Name+"."+f.Name+": "+f.Type.Name)
			}
		}
	}
	return items
}

func findLocalSymbolForLSP(mf *ast.ModuleFile, prog *types.Program, name string, line int) (*lexer.Span, string) {
	if mf == nil || name == "" {
		return nil, ""
	}
	targetLine := line + 1
	var enclosing *ast.FuncDecl
	for _, decl := range mf.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		if fn.Span.Line <= targetLine && (enclosing == nil || fn.Span.Line > enclosing.Span.Line) {
			enclosing = fn
		}
	}
	if enclosing == nil {
		return nil, ""
	}
	for i := range enclosing.Params {
		p := &enclosing.Params[i]
		if p.Name == name {
			sp := p.Span
			if sp.File == "" {
				sp = enclosing.Span
			}
			return &sp, p.Type.Name
		}
	}
	var walk func([]ast.Stmt) (*lexer.Span, string)
	walk = func(stmts []ast.Stmt) (*lexer.Span, string) {
		for _, st := range stmts {
			switch s := st.(type) {
			case *ast.LetStmt:
				if s.Name == name && s.Span.Line <= targetLine {
					tStr := "Any"
					if s.Type != nil && s.Type.Name != "" {
						tStr = s.Type.Name
					} else if prog != nil && s.Value != nil {
						if inferred, ok := prog.ExprTypes[s.Value]; ok {
							tStr = inferred.String()
						}
					}
					sp := s.Span
					return &sp, tStr
				}
			case *ast.ForStmt:
				if s.VarName == name || s.IndexName == name {
					sp := s.Span
					return &sp, "Any"
				}
				if sp, ts := walk(s.Body); sp != nil {
					return sp, ts
				}
			case *ast.WhileStmt:
				if sp, ts := walk(s.Body); sp != nil {
					return sp, ts
				}
			}
		}
		return nil, ""
	}
	return walk(enclosing.Body)
}

func pathToURI(p string) string {
	slash := filepath.ToSlash(filepath.Clean(p))
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	return "file://" + slash
}

func (s *Server) documentSymbols(uri string) []map[string]any {
	doc, ok := s.docs[uri]
	if !ok || doc.Module == nil {
		return []map[string]any{}
	}
	symbols := make([]map[string]any, 0, len(doc.Module.Decls))
	for _, decl := range doc.Module.Decls {
		name := declName(decl)
		if name == "" {
			continue
		}
		rng := spanToLSPRange(decl.GetSpan())
		symbols = append(symbols, map[string]any{
			"name":           name,
			"kind":           12,
			"range":          rng,
			"selectionRange": rng,
		})
	}
	return symbols
}

func (s *Server) hover(uri string, line, char int) any {
	doc, ok := s.docs[uri]
	if !ok {
		return nil
	}
	word := wordAt(doc.Text, line, char)
	if word == "" {
		return nil
	}
	dotted := dottedAt(doc.Text, line, char)
	var desc string
	if doc.Program != nil {
		if c, ok := doc.Program.Caps[word]; ok {
			if len(c.Commands) > 0 {
				desc = fmt.Sprintf("```dyadic\ncap %s { effect %s, risk %s, commands %v }\n```", c.Name, c.Effect, c.Risk, c.Commands)
			} else {
				desc = fmt.Sprintf("```dyadic\ncap %s { effect %s, risk %s }\n```", c.Name, c.Effect, c.Risk)
			}
		} else if fn := findFuncForLSP(doc.Program, word, dotted); fn != nil {
			kw := "fn"
			if fn.Workflow {
				kw = "workflow"
			} else if fn.Effectful {
				kw = "fx"
			}
			tparams := ""
			if len(fn.TypeParams) > 0 {
				tparams = "<" + strings.Join(fn.TypeParams, ", ") + ">"
			}
			ps := make([]string, len(fn.Params))
			for i, p := range fn.Params {
				ps[i] = p.Name + ": " + p.Type.Name
			}
			desc = fmt.Sprintf("```dyadic\n%s %s%s(%s) -> %s\n```", kw, fn.Name, tparams, strings.Join(ps, ", "), fn.ReturnType.Name)
		} else if td, ok := doc.Program.Types[word]; ok {
			if len(td.Alias.Fields) > 0 {
				fs := make([]string, len(td.Alias.Fields))
				for i, f := range td.Alias.Fields {
					fs[i] = f.Name + ": " + f.Type.Name
				}
				desc = fmt.Sprintf("```dyadic\ntype %s = { %s }\n```", td.Name, strings.Join(fs, ", "))
			} else {
				desc = fmt.Sprintf("```dyadic\ntype %s = %s\n```", td.Name, td.Alias.Name)
			}
		} else if ed, ok := doc.Program.Enums[word]; ok {
			vars := make([]string, len(ed.Variants))
			for i, v := range ed.Variants {
				vars[i] = v.Name
			}
			desc = fmt.Sprintf("```dyadic\nenum %s { %s }\n```", ed.Name, strings.Join(vars, ", "))
		} else if ag, ok := doc.Program.Agents[word]; ok {
			desc = fmt.Sprintf("```dyadic\nagent %s using %s\n```", ag.Name, ag.Role)
		} else if r, ok := doc.Program.Roles[word]; ok {
			desc = fmt.Sprintf("```dyadic\nrole %s (model: %s)\n```", r.Name, r.Model)
		}
		if desc == "" {
			if dot := strings.IndexByte(dotted, '.'); dot > 0 {
				if ed, ok := doc.Program.Enums[dotted[:dot]]; ok {
					desc = fmt.Sprintf("```dyadic\n%s (variant of enum %s)\n```", dotted, ed.Name)
				}
			}
		}
		if desc == "" {
			if _, typStr := findLocalSymbolForLSP(doc.Module, doc.Program, word, line); typStr != "" {
				desc = fmt.Sprintf("```dyadic\nlet %s: %s\n```", word, typStr)
			}
		}
	}
	if desc == "" {
		return nil
	}
	return map[string]any{
		"contents": map[string]any{
			"kind":  "markdown",
			"value": desc,
		},
	}
}

func declName(d ast.Decl) string {
	switch x := d.(type) {
	case *ast.TypeDecl:
		return "type " + x.Name
	case *ast.EnumDecl:
		return "enum " + x.Name
	case *ast.CapDecl:
		return "cap " + x.Name
	case *ast.RoleDecl:
		return "role " + x.Name
	case *ast.AgentDecl:
		return "agent " + x.Name
	case *ast.BudgetDecl:
		return "budget " + x.Spec.Name
	case *ast.FuncDecl:
		return x.Name
	default:
		return ""
	}
}

func uriToPath(uri string) string {
	if strings.HasPrefix(uri, "file://") {
		if u, err := url.Parse(uri); err == nil {
			p := u.Path
			if len(p) >= 3 && p[0] == '/' && p[2] == ':' {
				p = p[1:]
			}
			return filepath.FromSlash(p)
		}
	}
	if _, err := os.Stat(uri); err == nil {
		return uri
	}
	return uri
}

func toLSPDiagnostic(span lexer.Span, msg string) map[string]any {
	return map[string]any{
		"range":    spanToLSPRange(span),
		"severity": 1,
		"source":   "dyadic",
		"message":  msg,
	}
}

func spanToLSPRange(span lexer.Span) map[string]any {
	line := span.Line - 1
	if line < 0 {
		line = 0
	}
	col := span.Col - 1
	if col < 0 {
		col = 0
	}
	length := span.Length
	if length <= 0 {
		length = 1
	}
	return map[string]any{
		"start": map[string]int{"line": line, "character": col},
		"end":   map[string]int{"line": line, "character": col + length},
	}
}

func extractSpanFromMessage(msg string) lexer.Span {
	// Parse "file:line:col: message"
	idx1 := strings.IndexByte(msg, ':')
	if idx1 < 0 {
		return lexer.Span{Line: 1, Col: 1, Length: 1}
	}
	rest := msg[idx1+1:]
	// Skip Windows drive letter if present (e.g. C:\...)
	if len(msg) > 1 && idx1 == 1 {
		next := strings.IndexByte(rest, ':')
		if next >= 0 {
			rest = rest[next+1:]
		}
	}
	parts := strings.SplitN(rest, ":", 3)
	if len(parts) >= 2 {
		line, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		col, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 == nil && err2 == nil {
			return lexer.Span{Line: line, Col: col, Length: 1}
		}
	}
	return lexer.Span{Line: 1, Col: 1, Length: 1}
}

func wordAt(text string, line, char int) string {
	lines := strings.Split(text, "\n")
	if line < 0 || line >= len(lines) {
		return ""
	}
	ln := lines[line]
	if char < 0 || char >= len(ln) {
		return ""
	}
	isIdent := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
	}
	if !isIdent(ln[char]) {
		return ""
	}
	start, end := char, char
	for start > 0 && isIdent(ln[start-1]) {
		start--
	}
	for end < len(ln) && isIdent(ln[end]) {
		end++
	}
	return ln[start:end]
}

func dottedAt(text string, line, char int) string {
	lines := strings.Split(text, "\n")
	if line < 0 || line >= len(lines) {
		return ""
	}
	ln := lines[line]
	if char < 0 || char >= len(ln) {
		return ""
	}
	isDotIdent := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.'
	}
	if !isDotIdent(ln[char]) {
		return ""
	}
	start, end := char, char
	for start > 0 && isDotIdent(ln[start-1]) {
		start--
	}
	for end < len(ln) && isDotIdent(ln[end]) {
		end++
	}
	return strings.Trim(ln[start:end], ".")
}

func findFuncForLSP(prog *types.Program, word, dotted string) *ast.FuncDecl {
	if prog == nil {
		return nil
	}
	if fn, ok := prog.Functions[word]; ok && fn != nil {
		return fn
	}
	if dotted != "" {
		if fn, ok := prog.QualifiedFunctions[dotted]; ok {
			return fn
		}
		for qname, fn := range prog.QualifiedFunctions {
			if strings.HasSuffix(qname, "."+dotted) || strings.HasSuffix(qname, "."+word) {
				return fn
			}
		}
	}
	return nil
}

func readFrame(r *bufio.Reader) ([]byte, error) {
	contentLen := -1
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if trimmed == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(trimmed), "content-length:") {
			val := strings.TrimSpace(trimmed[len("content-length:"):])
			n, err := strconv.Atoi(val)
			if err != nil {
				return nil, fmt.Errorf("invalid Content-Length %q: %w", val, err)
			}
			contentLen = n
		}
	}
	if contentLen < 0 {
		return nil, fmt.Errorf("missing Content-Length header")
	}
	buf := make([]byte, contentLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeFrame(w io.Writer, msg *rpcMessage) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	header := fmt.Sprintf("Content-Length: %d\r\n\r\n", len(b))
	if _, err := io.WriteString(w, header); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
