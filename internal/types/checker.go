// Package types implements static type checking, purity checks, capability attenuation,
// speculation validation, and taint-flow verification for Dyadic programs.
package types

import (
	"fmt"
	"strings"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/lexer"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
)

// Type represents a resolved static type in Dyadic.
type Type struct {
	Kind    string // int | float | str | bool | duration | cost | void | any | list | map | struct | enum | func | tainted | typevar | module_ns | module_prefix
	Name    string
	Module  string
	Key     *Type
	Elem    *Type
	Args    []Type
	Params  []Type
	Return  *Type
	Fields  map[string]Type
	Tainted bool
}

var (
	TypeInt      = Type{Kind: "int", Name: "Int"}
	TypeFloat    = Type{Kind: "float", Name: "Float"}
	TypeStr      = Type{Kind: "str", Name: "Str"}
	TypeBool     = Type{Kind: "bool", Name: "Bool"}
	TypeDuration = Type{Kind: "duration", Name: "Duration"}
	TypeCost     = Type{Kind: "cost", Name: "Cost"}
	TypeVoid     = Type{Kind: "void", Name: "Void"}
	TypeAny      = Type{Kind: "any", Name: "Any"}
)

func ListOf(elem Type) Type {
	return Type{Kind: "list", Name: "List<" + elem.String() + ">", Elem: &elem}
}

func MapOf(k, v Type) Type {
	return Type{Kind: "map", Name: "Map<" + k.String() + ", " + v.String() + ">", Key: &k, Elem: &v}
}

func FuncOf(params []Type, ret Type) Type {
	return Type{Kind: "func", Name: "Fn", Params: params, Return: &ret}
}

func TaintedOf(inner Type) Type {
	if inner.Tainted {
		return inner
	}
	return Type{Kind: "tainted", Name: "Tainted<" + inner.String() + ">", Elem: &inner, Tainted: true}
}

func (t Type) UnwrapTaint() Type {
	if t.Tainted && t.Elem != nil {
		return *t.Elem
	}
	return t
}

func (t Type) String() string {
	if t.Tainted && t.Elem != nil {
		return "Tainted<" + t.Elem.String() + ">"
	}
	if t.Kind == "list" && t.Elem != nil {
		return "List<" + t.Elem.String() + ">"
	}
	if t.Kind == "map" && t.Key != nil && t.Elem != nil {
		return "Map<" + t.Key.String() + ", " + t.Elem.String() + ">"
	}
	if t.Kind == "func" && t.Return != nil {
		ps := make([]string, len(t.Params))
		for i, p := range t.Params {
			ps[i] = p.String()
		}
		return "fn(" + strings.Join(ps, ", ") + ") -> " + t.Return.String()
	}
	if t.Name != "" {
		if len(t.Args) > 0 {
			parts := make([]string, len(t.Args))
			for i, a := range t.Args {
				parts[i] = a.String()
			}
			return t.Name + "<" + strings.Join(parts, ", ") + ">"
		}
		return t.Name
	}
	return t.Kind
}

func RiskRank(risk string) int {
	switch risk {
	case "read":
		return 1
	case "safe":
		return 2
	case "mutate":
		return 3
	case "danger":
		return 4
	default:
		return 0
	}
}

type Diagnostic struct {
	Span     lexer.Span `json:"span"`
	Severity string     `json:"severity"` // error | warning
	Message  string     `json:"message"`
}

func (d Diagnostic) String() string {
	return fmt.Sprintf("%s: %s: %s", d.Span.String(), d.Severity, d.Message)
}

type DiagnosticsError struct {
	Diagnostics []Diagnostic
}

func (e *DiagnosticsError) Error() string {
	if len(e.Diagnostics) == 0 {
		return "type check failed"
	}
	var b strings.Builder
	for i, d := range e.Diagnostics {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(d.String())
	}
	return b.String()
}

type Program struct {
	Workspace          *project.Workspace
	Files              []*ast.ModuleFile
	Modules            map[string]bool
	Types              map[string]*ast.TypeDecl
	Enums              map[string]*ast.EnumDecl
	Caps               map[string]*ast.CapDecl
	Roles              map[string]*ast.RoleDecl
	Budgets            map[string]*ast.BudgetDecl
	Agents             map[string]*ast.AgentDecl
	LocalAgents        map[string]map[string]*ast.AgentDecl
	Functions          map[string]*ast.FuncDecl
	FunctionAmb        map[string]bool
	FuncModule         map[*ast.FuncDecl]string
	CanonicalFuncs     map[*ast.FuncDecl]string
	TypeModule         map[*ast.TypeDecl]string
	EnumModule         map[*ast.EnumDecl]string
	TypeAmb            map[string]bool
	EnumAmb            map[string]bool
	QualifiedTypes     map[string]*ast.TypeDecl
	QualifiedEnums     map[string]*ast.EnumDecl
	QualifiedFunctions map[string]*ast.FuncDecl
	FileAliases        map[*ast.ModuleFile]map[string]string
	Tests              []*ast.TestDecl
	Rules              []ast.PolicyRule
	SymbolOrigin       map[string]symbolMeta
	SystemName         string
	SystemMode         string
	SystemAudit        string
	ExprTypes          map[ast.Expr]Type
	CallCaps           map[ast.Expr]*ast.CapDecl
	ResolvedCalls      map[ast.Expr]string
	ResolvedEnums      map[ast.Expr]string
	ResolvedTypes      map[ast.Expr]string
	DynamicCalls       map[ast.Expr]bool
	Diagnostics        []Diagnostic
}

// CanonicalFuncName returns the unique compiled symbol name for fn within this program.
func (p *Program) CanonicalFuncName(fn *ast.FuncDecl) string {
	if fn == nil {
		return ""
	}
	if p != nil && p.CanonicalFuncs != nil {
		if name, ok := p.CanonicalFuncs[fn]; ok && name != "" {
			return name
		}
	}
	return fn.Name
}

// CanonicalTypeName returns the unique compiled type name for td within this program.
func (p *Program) CanonicalTypeName(td *ast.TypeDecl) string {
	if td == nil {
		return ""
	}
	if p != nil && p.TypeAmb[td.Name] {
		if modName := p.TypeModule[td]; modName != "" {
			return modName + "::" + td.Name
		}
	}
	return td.Name
}

// CanonicalEnumName returns the unique compiled enum name for ed within this program.
func (p *Program) CanonicalEnumName(ed *ast.EnumDecl) string {
	if ed == nil {
		return ""
	}
	if p != nil && p.EnumAmb[ed.Name] {
		if modName := p.EnumModule[ed]; modName != "" {
			return modName + "::" + ed.Name
		}
	}
	return ed.Name
}

type symbolMeta struct {
	Module string
	Pub    bool
	System bool
}

type checker struct {
	prog           *Program
	currentFile    *ast.ModuleFile
	currentFunc    *ast.FuncDecl
	currentRetType Type
	hasRetType     bool
	inLambda       bool
	lambdaRetTypes []Type
	stmtDiscard    bool
	expectedType   *Type
	overrideMod    string
	loopDepth      int
	grantedCaps    map[string]*ast.CapDecl
	approved       map[string]bool
	env            map[string]Type
	typeParams     map[string]bool
}

// Check runs static semantic analysis across all parsed module files in a workspace.
func Check(ws *project.Workspace, files []*ast.ModuleFile) (*Program, error) {
	prog := &Program{
		Workspace:          ws,
		Files:              files,
		Modules:            make(map[string]bool),
		Types:              make(map[string]*ast.TypeDecl),
		Enums:              make(map[string]*ast.EnumDecl),
		Caps:               make(map[string]*ast.CapDecl),
		Roles:              make(map[string]*ast.RoleDecl),
		Budgets:            make(map[string]*ast.BudgetDecl),
		Agents:             make(map[string]*ast.AgentDecl),
		LocalAgents:        make(map[string]map[string]*ast.AgentDecl),
		Functions:          make(map[string]*ast.FuncDecl),
		FunctionAmb:        make(map[string]bool),
		FuncModule:         make(map[*ast.FuncDecl]string),
		CanonicalFuncs:     make(map[*ast.FuncDecl]string),
		TypeModule:         make(map[*ast.TypeDecl]string),
		EnumModule:         make(map[*ast.EnumDecl]string),
		TypeAmb:            make(map[string]bool),
		EnumAmb:            make(map[string]bool),
		QualifiedTypes:     make(map[string]*ast.TypeDecl),
		QualifiedEnums:     make(map[string]*ast.EnumDecl),
		QualifiedFunctions: make(map[string]*ast.FuncDecl),
		FileAliases:        make(map[*ast.ModuleFile]map[string]string),
		SymbolOrigin:       make(map[string]symbolMeta),
		SystemMode:         "enforce",
		SystemAudit:        "write_ahead",
		ExprTypes:          make(map[ast.Expr]Type),
		CallCaps:           make(map[ast.Expr]*ast.CapDecl),
		ResolvedCalls:      make(map[ast.Expr]string),
		ResolvedEnums:      make(map[ast.Expr]string),
		ResolvedTypes:      make(map[ast.Expr]string),
		DynamicCalls:       make(map[ast.Expr]bool),
	}

	c := &checker{prog: prog}
	c.collectSymbols(files)
	c.validateImports(files)
	c.validateTopLevelDecls()
	c.checkAllFunctions()
	c.checkAllTests()

	var errs []Diagnostic
	for _, d := range prog.Diagnostics {
		if d.Severity == "error" {
			errs = append(errs, d)
		}
	}
	if len(errs) > 0 {
		return prog, &DiagnosticsError{Diagnostics: errs}
	}
	return prog, nil
}

func (c *checker) errf(span lexer.Span, format string, args ...any) {
	c.prog.Diagnostics = append(c.prog.Diagnostics, Diagnostic{
		Span:     span,
		Severity: "error",
		Message:  fmt.Sprintf(format, args...),
	})
}

func moduleNameOfFile(mf *ast.ModuleFile) string {
	if mf.Module != "" {
		return mf.Module
	}
	if mf.Package != nil && mf.Package.Name != "" {
		return mf.Package.Name
	}
	if mf.System != "" {
		return mf.System
	}
	return ""
}

func (c *checker) collectSymbols(files []*ast.ModuleFile) {
	c.prog.Modules["std.core"] = true
	c.prog.Modules["std.text"] = true
	c.prog.Modules["std.collections"] = true
	c.prog.Modules["std.verify"] = true
	c.prog.Modules["std.math"] = true
	c.prog.Modules["std.selfhost"] = true
	c.prog.Modules["std.compiler"] = true

	for _, mf := range files {
		modName := moduleNameOfFile(mf)
		if modName != "" {
			c.prog.Modules[modName] = true
		}
		if mf.System != "" {
			c.prog.SystemName = mf.System
		}
		if mf.Mode != "" {
			c.prog.SystemMode = mf.Mode
		}
		if mf.Audit != "" {
			c.prog.SystemAudit = mf.Audit
		}
		c.prog.Rules = append(c.prog.Rules, mf.Rules...)
		isSys := mf.Kind == project.KindSystem

		for _, decl := range mf.Decls {
			switch d := decl.(type) {
			case *ast.TypeDecl:
				c.prog.TypeModule[d] = modName
				if modName != "" {
					qKey := modName + "." + d.Name
					if _, existsQ := c.prog.QualifiedTypes[qKey]; existsQ {
						c.errf(d.Span, "duplicate type %q in module %q", d.Name, modName)
					} else {
						c.prog.QualifiedTypes[qKey] = d
						c.prog.SymbolOrigin["type:"+qKey] = symbolMeta{Module: modName, Pub: d.Pub, System: isSys}
					}
				}
				if prev, exists := c.prog.Types[d.Name]; exists {
					if modName != "" && c.prog.TypeModule[prev] != "" && c.prog.TypeModule[prev] != modName {
						c.prog.TypeAmb[d.Name] = true
					} else if modName == "" {
						c.errf(d.Span, "duplicate type %q", d.Name)
					}
				} else {
					c.prog.Types[d.Name] = d
					c.prog.SymbolOrigin["type:"+d.Name] = symbolMeta{Module: modName, Pub: d.Pub, System: isSys}
				}
			case *ast.EnumDecl:
				c.prog.EnumModule[d] = modName
				if modName != "" {
					qKey := modName + "." + d.Name
					if _, existsQ := c.prog.QualifiedEnums[qKey]; existsQ {
						c.errf(d.Span, "duplicate enum %q in module %q", d.Name, modName)
					} else {
						c.prog.QualifiedEnums[qKey] = d
						c.prog.SymbolOrigin["enum:"+qKey] = symbolMeta{Module: modName, Pub: d.Pub, System: isSys}
					}
				}
				if prev, exists := c.prog.Enums[d.Name]; exists {
					if modName != "" && c.prog.EnumModule[prev] != "" && c.prog.EnumModule[prev] != modName {
						c.prog.EnumAmb[d.Name] = true
					} else if modName == "" {
						c.errf(d.Span, "duplicate enum %q", d.Name)
					}
				} else {
					c.prog.Enums[d.Name] = d
					c.prog.SymbolOrigin["enum:"+d.Name] = symbolMeta{Module: modName, Pub: d.Pub, System: isSys}
				}
			case *ast.CapDecl:
				if _, exists := c.prog.Caps[d.Name]; exists {
					c.errf(d.Span, "duplicate capability %q", d.Name)
				} else {
					c.prog.Caps[d.Name] = d
					c.prog.SymbolOrigin["cap:"+d.Name] = symbolMeta{Module: modName, Pub: d.Pub, System: isSys}
				}
			case *ast.RoleDecl:
				if _, exists := c.prog.Roles[d.Name]; exists {
					c.errf(d.Span, "duplicate role %q", d.Name)
				} else {
					c.prog.Roles[d.Name] = d
					c.prog.SymbolOrigin["role:"+d.Name] = symbolMeta{Module: modName, Pub: d.Pub, System: isSys}
				}
			case *ast.BudgetDecl:
				name := d.Spec.Name
				if name == "" {
					name = "default"
				}
				if _, exists := c.prog.Budgets[name]; exists {
					c.errf(d.Span, "duplicate budget %q", name)
				} else {
					c.prog.Budgets[name] = d
					c.prog.SymbolOrigin["budget:"+name] = symbolMeta{Module: modName, Pub: d.Pub, System: isSys}
				}
			case *ast.AgentDecl:
				if _, exists := c.prog.Agents[d.Name]; exists {
					c.errf(d.Span, "duplicate agent %q", d.Name)
				} else {
					c.prog.Agents[d.Name] = d
					c.prog.SymbolOrigin["agent:"+d.Name] = symbolMeta{Module: modName, Pub: d.Pub, System: isSys}
				}
			case *ast.FuncDecl:
				c.prog.FuncModule[d] = modName
				qKey := d.Name
				if modName != "" {
					qKey = modName + "." + d.Name
				}
				if prevQ, existsQ := c.prog.QualifiedFunctions[qKey]; existsQ {
					if !prevQ.HasBody && d.HasBody {
						c.prog.QualifiedFunctions[qKey] = d
					} else if prevQ.HasBody && !d.HasBody {
						// Signature declaration matches existing body in same module.
					} else if modName != "" {
						c.errf(d.Span, "duplicate function %q in module %q", d.Name, modName)
					}
				} else {
					c.prog.QualifiedFunctions[qKey] = d
				}

				if prev, exists := c.prog.Functions[d.Name]; exists {
					if modName != "" && c.prog.FuncModule[prev] != "" && c.prog.FuncModule[prev] != modName {
						c.prog.FunctionAmb[d.Name] = true
					} else if !prev.HasBody && d.HasBody {
						c.prog.Functions[d.Name] = d
						c.prog.SymbolOrigin["func:"+d.Name] = symbolMeta{Module: modName, Pub: d.Pub, System: isSys}
					} else if prev.HasBody && !d.HasBody {
						// Signature declaration matches existing body.
					} else if modName == "" {
						c.errf(d.Span, "duplicate function %q", d.Name)
					}
				} else {
					c.prog.Functions[d.Name] = d
					c.prog.SymbolOrigin["func:"+d.Name] = symbolMeta{Module: modName, Pub: d.Pub, System: isSys}
				}
			case *ast.TestDecl:
				c.prog.Tests = append(c.prog.Tests, d)
			}
		}
	}

	for _, mf := range files {
		modName := moduleNameOfFile(mf)
		for _, decl := range mf.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if c.prog.FunctionAmb[fn.Name] && modName != "" {
				c.prog.CanonicalFuncs[fn] = modName + "::" + fn.Name
			} else {
				c.prog.CanonicalFuncs[fn] = fn.Name
			}
		}
	}
}

func (c *checker) validateImports(files []*ast.ModuleFile) {
	for _, mf := range files {
		aliases := make(map[string]string)
		for _, imp := range mf.Imports {
			if !c.prog.Modules[imp.Path] {
				c.errf(imp.Span, "unknown imported module %q", imp.Path)
			}
			aliases[imp.Path] = imp.Path
			if dot := strings.LastIndexByte(imp.Path, '.'); dot >= 0 && dot+1 < len(imp.Path) {
				leaf := imp.Path[dot+1:]
				if _, exists := aliases[leaf]; !exists {
					aliases[leaf] = imp.Path
				}
			}
		}
		c.prog.FileAliases[mf] = aliases
	}
}

func (c *checker) checkVisibility(kind, name string, span lexer.Span) {
	if c.currentFile == nil {
		return
	}
	curMod := moduleNameOfFile(c.currentFile)
	if curMod == "" {
		return
	}
	meta, ok := c.prog.SymbolOrigin[kind+":"+name]
	if !ok || meta.System || meta.Module == "" || meta.Module == curMod {
		return
	}
	if !meta.Pub {
		c.errf(span, "%s %q in module %q is private; mark it pub to use from module %q", kind, name, meta.Module, curMod)
	}
}

func (c *checker) checkTypeDeclVisibility(td *ast.TypeDecl, span lexer.Span) {
	if td == nil || c.currentFile == nil {
		return
	}
	curMod := moduleNameOfFile(c.currentFile)
	if curMod == "" {
		return
	}
	modName := c.prog.TypeModule[td]
	if modName == "" || modName == curMod || td.Pub {
		return
	}
	c.errf(span, "type %q in module %q is private; mark it pub to use from module %q", td.Name, modName, curMod)
}

func (c *checker) checkEnumDeclVisibility(ed *ast.EnumDecl, span lexer.Span) {
	if ed == nil || c.currentFile == nil {
		return
	}
	curMod := moduleNameOfFile(c.currentFile)
	if curMod == "" {
		return
	}
	modName := c.prog.EnumModule[ed]
	if modName == "" || modName == curMod || ed.Pub {
		return
	}
	c.errf(span, "enum %q in module %q is private; mark it pub to use from module %q", ed.Name, modName, curMod)
}

func (c *checker) validateTopLevelDecls() {
	for _, mf := range c.prog.Files {
		if mf.Package != nil {
			for _, req := range mf.Package.Requires {
				if _, ok := c.prog.Caps[req]; !ok {
					c.errf(mf.Package.Span, "package %q requires unknown capability %q", mf.Package.Name, req)
				}
			}
		}
		for _, rule := range mf.Rules {
			if _, ok := c.prog.Caps[rule.Target]; !ok {
				c.errf(rule.Span, "policy rule references unknown capability %q", rule.Target)
			}
		}
		for _, decl := range mf.Decls {
			switch d := decl.(type) {
			case *ast.CapDecl:
				if d.Effect == "" {
					c.errf(d.Span, "capability %q must declare an effect", d.Name)
				}
				if RiskRank(d.Risk) == 0 {
					c.errf(d.Span, "capability %q has invalid risk %q (expected read, safe, mutate, or danger)", d.Name, d.Risk)
				}
			case *ast.RoleDecl:
				if d.Model == "" {
					c.errf(d.Span, "role %q must declare a model", d.Name)
				}
			case *ast.AgentDecl:
				c.validateAgent(d, nil)
			}
		}
	}
}

func (c *checker) validateAgent(ag *ast.AgentDecl, callerCaps map[string]*ast.CapDecl) {
	roleName := strings.TrimPrefix(ag.Role, "role.")
	if _, ok := c.prog.Roles[roleName]; !ok && ag.Role != "" {
		c.errf(ag.Span, "agent %q references unknown role %q", ag.Name, ag.Role)
	}
	for _, capName := range ag.Caps {
		if _, ok := c.prog.Caps[capName]; !ok {
			c.errf(ag.Span, "agent %q references unknown capability %q", ag.Name, capName)
			continue
		}
		if callerCaps != nil {
			if _, granted := callerCaps[capName]; !granted {
				c.errf(ag.Span, "agent %q requests capability %q not granted by enclosing workflow", ag.Name, capName)
			}
		}
	}
}

func (c *checker) checkAllFunctions() {
	seen := make(map[*ast.FuncDecl]bool)
	for _, mf := range c.prog.Files {
		c.currentFile = mf
		modName := moduleNameOfFile(mf)
		for _, decl := range mf.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			qKey := fn.Name
			if modName != "" {
				qKey = modName + "." + fn.Name
			}
			canonical := c.prog.QualifiedFunctions[qKey]
			if canonical == nil {
				canonical = c.prog.Functions[fn.Name]
			}
			if !fn.HasBody && canonical != fn {
				continue
			}
			if seen[fn] {
				continue
			}
			seen[fn] = true
			c.checkFunction(fn)
		}
	}
}

func (c *checker) checkAllTests() {
	for _, mf := range c.prog.Files {
		c.currentFile = mf
		for _, decl := range mf.Decls {
			td, ok := decl.(*ast.TestDecl)
			if !ok {
				continue
			}
			synth := &ast.FuncDecl{
				Name:       "test:" + td.Name,
				Effectful:  true,
				Workflow:   true,
				ReturnType: ast.TypeRef{Name: "Void"},
				HasBody:    true,
				Span:       td.Span,
			}
			c.currentFunc = synth
			c.grantedCaps = make(map[string]*ast.CapDecl, len(c.prog.Caps))
			for k, v := range c.prog.Caps {
				c.grantedCaps[k] = v
			}
			c.approved = make(map[string]bool)
			c.env = make(map[string]Type)
			for _, st := range td.Body {
				c.checkStmt(st)
			}
		}
	}
}

func (c *checker) checkFunction(fn *ast.FuncDecl) {
	c.currentFunc = fn
	c.grantedCaps = make(map[string]*ast.CapDecl)
	c.approved = make(map[string]bool)
	c.env = make(map[string]Type)
	savedTP := c.typeParams
	if len(fn.TypeParams) > 0 {
		tp := make(map[string]bool, len(fn.TypeParams))
		for _, name := range fn.TypeParams {
			tp[name] = true
		}
		c.typeParams = tp
	} else {
		c.typeParams = nil
	}
	defer func() { c.typeParams = savedTP }()

	if !fn.Effectful && !fn.Workflow {
		if len(fn.Caps) > 0 {
			c.errf(fn.Span, "pure fn %q cannot declare capabilities with [...]", fn.Name)
		}
		if fn.Speculatable {
			c.errf(fn.Span, "pure fn %q does not need speculatable modifier", fn.Name)
		}
	}

	for _, capName := range fn.Caps {
		capDecl, ok := c.prog.Caps[capName]
		if !ok {
			c.errf(fn.Span, "function %q references unknown capability %q", fn.Name, capName)
			continue
		}
		c.checkVisibility("cap", capName, fn.Span)
		c.grantedCaps[capName] = capDecl
	}

	if fn.Speculatable {
		for _, capDecl := range c.grantedCaps {
			if capDecl.Risk != "read" {
				c.errf(fn.Span, "speculatable fx %q cannot use non-read capability %q (risk=%s)", fn.Name, capDecl.Name, capDecl.Risk)
			}
		}
	}

	if fn.Budget != nil && fn.Budget.Ref != "" {
		if _, ok := c.prog.Budgets[fn.Budget.Ref]; !ok {
			c.errf(fn.Budget.Span, "unknown budget profile %q", fn.Budget.Ref)
		}
	}

	if len(fn.Agents) > 0 {
		localMap := make(map[string]*ast.AgentDecl, len(fn.Agents))
		for i := range fn.Agents {
			ag := &fn.Agents[i]
			c.validateAgent(ag, c.grantedCaps)
			localMap[ag.Name] = ag
		}
		c.prog.LocalAgents[fn.Name] = localMap
	}

	for _, p := range fn.Params {
		c.env[p.Name] = c.resolveTypeRef(p.Type, p.Span)
	}

	retType := c.resolveTypeRef(fn.ReturnType, fn.Span)
	if !fn.HasBody {
		return
	}

	savedRet := c.currentRetType
	savedHasRet := c.hasRetType
	c.currentRetType = retType
	c.hasRetType = true
	defer func() {
		c.currentRetType = savedRet
		c.hasRetType = savedHasRet
	}()

	lastType, terminated := c.checkBlock(fn.Body, retType.Kind != "void")

	if retType.Kind != "void" && !c.assignable(lastType, retType) {
		if terminated && lastType.Kind == "void" {
			return
		}
		c.errf(fn.Span, "function %q returns %s, expected %s", fn.Name, lastType.String(), retType.String())
	}
}

func stmtsTerminateControl(stmts []ast.Stmt) bool {
	if len(stmts) == 0 {
		return false
	}
	last := stmts[len(stmts)-1]
	switch s := last.(type) {
	case *ast.ReturnStmt, *ast.BreakStmt, *ast.ContinueStmt:
		return true
	case *ast.ExprStmt:
		return exprTerminatesControl(s.Expr)
	default:
		return false
	}
}

func exprTerminatesControl(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.IfExpr:
		return len(x.Else) > 0 && stmtsTerminateControl(x.Then) && stmtsTerminateControl(x.Else)
	case *ast.MatchExpr:
		if len(x.Arms) == 0 {
			return false
		}
		for _, arm := range x.Arms {
			if len(arm.Stmts) == 0 || !stmtsTerminateControl(arm.Stmts) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func (c *checker) checkBlock(stmts []ast.Stmt, wantValue bool) (Type, bool) {
	lastType := TypeVoid
	terminated := false
	for i, st := range stmts {
		isLast := i == len(stmts)-1
		prevDiscard := c.stmtDiscard
		if !wantValue || !isLast {
			c.stmtDiscard = true
		} else {
			c.stmtDiscard = false
		}
		t := c.checkStmt(st)
		c.stmtDiscard = prevDiscard
		if isLast {
			lastType = t
		}
		if _, isRet := st.(*ast.ReturnStmt); isRet {
			lastType = t
			terminated = true
		}
	}
	if stmtsTerminateControl(stmts) {
		terminated = true
	}
	return lastType, terminated
}

func (c *checker) checkStmt(stmt ast.Stmt) Type {
	switch s := stmt.(type) {
	case *ast.LetStmt:
		c.checkModifiers(s.Mod, s.Span)
		if s.Type != nil {
			wantType := c.resolveTypeRef(*s.Type, s.Span)
			valType := c.checkExprExpected(s.Value, &wantType)
			if !c.assignable(valType, wantType) {
				c.errf(s.Span, "let %s annotated as %s, got %s", s.Name, wantType.String(), valType.String())
			}
			c.env[s.Name] = wantType
			return wantType
		}
		valType := c.checkExpr(s.Value)
		c.env[s.Name] = valType
		return valType
	case *ast.AssignStmt:
		prevType, exists := c.env[s.Name]
		if !exists {
			c.errf(s.Span, "cannot assign to undefined variable %q", s.Name)
			return c.checkExpr(s.Value)
		}
		valType := c.checkExprExpected(s.Value, &prevType)
		if valType.Tainted {
			c.env[s.Name] = TaintedOf(prevType.UnwrapTaint())
		} else if !c.assignable(valType, prevType) {
			c.errf(s.Span, "cannot assign %s to %q of type %s", valType.String(), s.Name, prevType.String())
		}
		return valType
	case *ast.ForStmt:
		iterType := c.checkExpr(s.Iterable)
		unwrapped := iterType.UnwrapTaint()
		var elemType Type
		switch unwrapped.Kind {
		case "list":
			if unwrapped.Elem != nil {
				elemType = *unwrapped.Elem
			} else {
				elemType = TypeAny
			}
		case "any":
			elemType = TypeAny
		default:
			c.errf(s.Iterable.GetSpan(), "for loop expects List<T>, got %s", iterType.String())
			elemType = TypeAny
		}
		if iterType.Tainted {
			elemType = TaintedOf(elemType)
		}
		saved := c.cloneEnv()
		c.loopDepth++
		if s.IndexName != "" {
			c.env[s.IndexName] = TypeInt
		}
		c.env[s.VarName] = elemType
		c.checkBlock(s.Body, false)
		c.loopDepth--
		c.env = saved
		return TypeVoid
	case *ast.WhileStmt:
		condT := c.checkExpr(s.Cond)
		if condT.UnwrapTaint().Kind != "bool" && condT.Kind != "any" {
			c.errf(s.Cond.GetSpan(), "while condition must evaluate to Bool, got %s", condT.String())
		}
		saved := c.cloneEnv()
		c.loopDepth++
		c.checkBlock(s.Body, false)
		c.loopDepth--
		c.env = saved
		return TypeVoid
	case *ast.BreakStmt:
		if c.loopDepth <= 0 {
			c.errf(s.Span, "break used outside of loop")
		}
		return TypeVoid
	case *ast.ContinueStmt:
		if c.loopDepth <= 0 {
			c.errf(s.Span, "continue used outside of loop")
		}
		return TypeVoid
	case *ast.IndexAssignStmt:
		targetT := c.checkExpr(s.Target)
		idxT := c.checkExpr(s.Index)
		valT := c.checkExpr(s.Value)
		unwrapped := targetT.UnwrapTaint()
		switch unwrapped.Kind {
		case "list":
			if idxT.UnwrapTaint().Kind != "int" && idxT.Kind != "any" {
				c.errf(s.Index.GetSpan(), "list index assignment requires Int index, got %s", idxT.String())
			}
			if unwrapped.Elem != nil && !c.assignable(valT, *unwrapped.Elem) {
				c.errf(s.Value.GetSpan(), "cannot assign %s to List<%s> element", valT.String(), unwrapped.Elem.String())
			}
		case "map":
			if unwrapped.Key != nil && !c.assignable(idxT, *unwrapped.Key) {
				c.errf(s.Index.GetSpan(), "map key expects %s, got %s", unwrapped.Key.String(), idxT.String())
			}
			if unwrapped.Elem != nil && !c.assignable(valT, *unwrapped.Elem) {
				c.errf(s.Value.GetSpan(), "cannot assign %s to Map<%s, %s> value", valT.String(), unwrapped.Key.String(), unwrapped.Elem.String())
			}
		case "str":
			c.errf(s.Span, "cannot mutate index of immutable Str")
		case "any":
		default:
			c.errf(s.Span, "cannot index-assign into value of type %s", targetT.String())
		}
		if valT.Tainted {
			if id, ok := s.Target.(*ast.IdentExpr); ok {
				c.env[id.Name] = TaintedOf(unwrapped)
			}
		}
		return TypeVoid
	case *ast.FieldAssignStmt:
		targetT := c.checkExpr(s.Target)
		valT := c.checkExpr(s.Value)
		unwrapped := targetT.UnwrapTaint()
		switch {
		case unwrapped.Kind == "any":
		case unwrapped.Kind == "map":
			if unwrapped.Key != nil && unwrapped.Key.Kind != "str" && unwrapped.Key.Kind != "any" {
				c.errf(s.Span, "field assignment on Map expects Str keys, got %s", unwrapped.Key.String())
			}
			if unwrapped.Elem != nil && !c.assignable(valT, *unwrapped.Elem) {
				c.errf(s.Value.GetSpan(), "cannot assign %s to field %q expecting %s", valT.String(), s.Field, unwrapped.Elem.String())
			}
		case unwrapped.Fields != nil:
			ft, ok := unwrapped.Fields[s.Field]
			if !ok {
				c.errf(s.Span, "type %s has no field %q", targetT.String(), s.Field)
			} else if !c.assignable(valT, ft) {
				c.errf(s.Value.GetSpan(), "cannot assign %s to field %s.%s expecting %s", valT.String(), targetT.String(), s.Field, ft.String())
			}
		default:
			c.errf(s.Span, "cannot assign field %q on value of type %s", s.Field, targetT.String())
		}
		if valT.Tainted {
			if id, ok := s.Target.(*ast.IdentExpr); ok {
				c.env[id.Name] = TaintedOf(unwrapped)
			}
		}
		return TypeVoid
	case *ast.ReturnStmt:
		retT := TypeVoid
		if s.Value != nil {
			if c.hasRetType && !c.inLambda {
				retT = c.checkExprExpected(s.Value, &c.currentRetType)
			} else {
				retT = c.checkExpr(s.Value)
			}
		}
		if c.inLambda {
			c.lambdaRetTypes = append(c.lambdaRetTypes, retT)
		} else if c.hasRetType && c.currentFunc != nil {
			if !c.assignable(retT, c.currentRetType) {
				c.errf(s.Span, "return type %s does not match enclosing function %q return type %s", retT.String(), c.currentFunc.Name, c.currentRetType.String())
			}
		}
		return retT
	case *ast.RequireApprovalStmt:
		if !c.currentFunc.Effectful && !c.currentFunc.Workflow {
			c.errf(s.Span, "require approval is forbidden inside pure fn %q", c.currentFunc.Name)
		}
		capDecl, ok := c.grantedCaps[s.Target]
		if !ok {
			c.errf(s.Span, "require approval targets %q which is not in function capability grant", s.Target)
		} else {
			c.approved[capDecl.Name] = true
		}
		return TypeVoid
	case *ast.ExprStmt:
		c.checkModifiers(s.Mod, s.Span)
		return c.checkExprWithMode(s.Expr, !c.stmtDiscard)
	default:
		return TypeVoid
	}
}

func (c *checker) checkModifiers(mod ast.Modifiers, span lexer.Span) {
	if mod.When != nil {
		wt := c.checkExpr(mod.When)
		if wt.UnwrapTaint().Kind != "bool" && wt.Kind != "any" {
			c.errf(mod.When.GetSpan(), "when guard must evaluate to Bool, got %s", wt.String())
		}
	}
	if mod.Retry < 0 || mod.Retry > 5 {
		c.errf(span, "retry count %d out of supported bounds (0..5)", mod.Retry)
	}
	if mod.BackoffMS > 0 && mod.Retry == 0 {
		c.errf(span, "backoff requires a positive retry count")
	}
	if mod.TimeoutMS < 0 {
		c.errf(span, "timeout must be positive")
	}
	if mod.OnFailure != "" && mod.OnFailure != "stop" && mod.OnFailure != "continue" {
		c.errf(span, "invalid on failure policy %q (expected stop or continue)", mod.OnFailure)
	}
}

func (c *checker) checkExpr(expr ast.Expr) Type {
	return c.checkExprWithMode(expr, true)
}

func (c *checker) checkExprExpected(expr ast.Expr, want *Type) Type {
	prevExp := c.expectedType
	c.expectedType = want
	t := c.checkExprWithMode(expr, true)
	c.expectedType = prevExp
	return t
}

func (c *checker) checkExprWithMode(expr ast.Expr, wantValue bool) Type {
	if expr == nil {
		return TypeVoid
	}
	prevDiscard := c.stmtDiscard
	c.stmtDiscard = !wantValue
	t := c.inferExpr(expr)
	c.stmtDiscard = prevDiscard
	c.prog.ExprTypes[expr] = t
	return t
}

func (c *checker) inferExpr(expr ast.Expr) Type {
	switch e := expr.(type) {
	case *ast.LiteralExpr:
		switch e.Kind {
		case "int":
			return TypeInt
		case "float":
			return TypeFloat
		case "string":
			return TypeStr
		case "bool":
			return TypeBool
		case "duration":
			return TypeDuration
		default:
			return TypeAny
		}

	case *ast.IdentExpr:
		if t, ok := c.env[e.Name]; ok {
			return t
		}
		if ag := c.lookupAgent(e.Name); ag != nil {
			return Type{Kind: "agent", Name: ag.Name}
		}
		if fn, ok, _ := c.resolveFuncTarget(e.Name); ok && fn != nil {
			c.checkFuncDeclVisibility(fn, e.Span)
			c.prog.ResolvedCalls[e] = c.prog.CanonicalFuncName(fn)
			return c.funcDeclType(fn)
		}
		switch e.Name {
		case "io", "net", "fs", "memory", "agent", "shell", "workspace":
			return Type{Kind: "namespace", Name: e.Name}
		case "user", "project", "run":
			return TypeStr
		}
		if ed := c.resolveEnumByName(e.Name); ed != nil {
			return Type{Kind: "enum_type", Name: ed.Name, Module: c.prog.EnumModule[ed]}
		}
		if modPath, ok := c.resolveModuleAlias(e.Name); ok {
			return Type{Kind: "module_ns", Name: modPath}
		}
		if c.isModulePrefix(e.Name) {
			return Type{Kind: "module_prefix", Name: e.Name}
		}
		c.errf(e.Span, "undefined identifier %q", e.Name)
		return TypeAny

	case *ast.ListExpr:
		var expElem *Type
		if c.expectedType != nil {
			exp := c.expectedType.UnwrapTaint()
			if exp.Kind == "list" && exp.Elem != nil && exp.Elem.Kind != "any" {
				expElem = exp.Elem
			}
		}
		prevExp := c.expectedType
		c.expectedType = nil
		defer func() { c.expectedType = prevExp }()

		if len(e.Items) == 0 {
			if expElem != nil {
				return ListOf(*expElem)
			}
			return ListOf(TypeAny)
		}
		anyTainted := false
		if expElem != nil {
			for _, item := range e.Items {
				it := c.checkExprExpected(item, expElem)
				if it.Tainted {
					anyTainted = true
				}
				if !c.assignable(it.UnwrapTaint(), *expElem) {
					c.errf(item.GetSpan(), "list elements must have compatible types: expected %s, got %s", expElem.String(), it.UnwrapTaint().String())
				}
			}
			res := ListOf(*expElem)
			if anyTainted {
				return TaintedOf(res)
			}
			return res
		}
		first := c.checkExpr(e.Items[0])
		anyTainted = first.Tainted
		elemT := first.UnwrapTaint()
		mixed := false
		for _, item := range e.Items[1:] {
			it := c.checkExpr(item)
			if it.Tainted {
				anyTainted = true
			}
			if !mixed {
				merged, ok := c.unifyTypesStrict(elemT, it.UnwrapTaint())
				if !ok {
					mixed = true
					elemT = TypeAny
				} else {
					elemT = merged
				}
			}
		}
		res := ListOf(elemT)
		if anyTainted {
			return TaintedOf(res)
		}
		return res

	case *ast.MapExpr:
		var expKey, expVal *Type
		if c.expectedType != nil {
			exp := c.expectedType.UnwrapTaint()
			if exp.Kind == "map" {
				if exp.Key != nil && exp.Key.Kind != "any" {
					expKey = exp.Key
				}
				if exp.Elem != nil && exp.Elem.Kind != "any" {
					expVal = exp.Elem
				}
			}
		}
		prevExp := c.expectedType
		c.expectedType = nil
		defer func() { c.expectedType = prevExp }()

		if len(e.Entries) == 0 {
			kT := TypeStr
			vT := TypeAny
			if expKey != nil {
				kT = *expKey
			}
			if expVal != nil {
				vT = *expVal
			}
			return MapOf(kT, vT)
		}
		if expKey != nil || expVal != nil {
			anyTainted := false
			keyT := TypeStr
			if expKey != nil {
				keyT = *expKey
			}
			valT := TypeAny
			if expVal != nil {
				valT = *expVal
			}
			for i, ent := range e.Entries {
				ekt := c.checkExprExpected(ent.Key, expKey)
				evt := c.checkExprExpected(ent.Value, expVal)
				if ekt.Tainted || evt.Tainted {
					anyTainted = true
				}
				if expKey != nil {
					if !c.assignable(ekt.UnwrapTaint(), *expKey) {
						c.errf(ent.Key.GetSpan(), "map keys must have compatible types: expected %s, got %s", expKey.String(), ekt.UnwrapTaint().String())
					}
				} else if i == 0 {
					keyT = ekt.UnwrapTaint()
				} else if mergedK, ok := c.unifyTypesStrict(keyT, ekt.UnwrapTaint()); !ok {
					c.errf(ent.Key.GetSpan(), "map keys must have compatible types: expected %s, got %s", keyT.String(), ekt.UnwrapTaint().String())
				} else {
					keyT = mergedK
				}
				if expVal != nil && !c.assignable(evt.UnwrapTaint(), *expVal) {
					c.errf(ent.Value.GetSpan(), "map values must have compatible types: expected %s, got %s", expVal.String(), evt.UnwrapTaint().String())
				}
			}
			res := MapOf(keyT, valT)
			if anyTainted {
				return TaintedOf(res)
			}
			return res
		}
		kt := c.checkExpr(e.Entries[0].Key)
		vt := c.checkExpr(e.Entries[0].Value)
		anyTainted := kt.Tainted || vt.Tainted
		keyT := kt.UnwrapTaint()
		valT := vt.UnwrapTaint()
		mixedVals := false
		for _, ent := range e.Entries[1:] {
			ekt := c.checkExpr(ent.Key)
			evt := c.checkExpr(ent.Value)
			if ekt.Tainted || evt.Tainted {
				anyTainted = true
			}
			if mergedK, ok := c.unifyTypesStrict(keyT, ekt.UnwrapTaint()); !ok {
				c.errf(ent.Key.GetSpan(), "map keys must have compatible types: expected %s, got %s", keyT.String(), ekt.UnwrapTaint().String())
			} else {
				keyT = mergedK
			}
			if !mixedVals {
				if mergedV, ok := c.unifyTypesStrict(valT, evt.UnwrapTaint()); !ok {
					mixedVals = true
					valT = TypeAny
				} else {
					valT = mergedV
				}
			}
		}
		res := MapOf(keyT, valT)
		if anyTainted {
			return TaintedOf(res)
		}
		return res

	case *ast.LambdaExpr:
		savedEnv := c.cloneEnv()
		savedInLam := c.inLambda
		savedLamRets := c.lambdaRetTypes
		c.inLambda = true
		c.lambdaRetTypes = nil
		pTypes := make([]Type, len(e.Params))
		for i, param := range e.Params {
			pt := TypeAny
			if param.Type.Name != "" {
				pt = c.resolveTypeRef(param.Type, param.Span)
			}
			pTypes[i] = pt
			c.env[param.Name] = pt
		}
		retT, _ := c.checkBlock(e.Body, true)
		for _, rt := range c.lambdaRetTypes {
			if merged, ok := c.unifyTypesStrict(retT, rt); ok {
				retT = merged
			} else {
				c.errf(e.Span, "lambda returns inconsistent types: %s and %s", retT.String(), rt.String())
			}
		}
		c.lambdaRetTypes = savedLamRets
		c.inLambda = savedInLam
		c.env = savedEnv
		return FuncOf(pTypes, retT)

	case *ast.StructExpr:
		if e.TypeName == "" {
			for _, f := range e.Fields {
				c.checkExpr(f.Value)
			}
			return Type{Kind: "struct", Name: "Record"}
		}
		td := c.resolveTypeByName(e.TypeName)
		if td == nil {
			c.errf(e.Span, "unknown struct type %q", e.TypeName)
			for _, f := range e.Fields {
				c.checkExpr(f.Value)
			}
			return TypeAny
		}
		c.checkTypeDeclVisibility(td, e.Span)
		c.prog.ResolvedTypes[e] = c.prog.CanonicalTypeName(td)
		fieldTypes := make([]Type, len(e.Fields))
		anyTainted := false
		for i, f := range e.Fields {
			ft := c.checkExpr(f.Value)
			fieldTypes[i] = ft
			if ft.Tainted {
				anyTainted = true
			}
		}
		var subst map[string]Type
		if len(td.TypeParams) > 0 {
			tpSet := make(map[string]bool, len(td.TypeParams))
			subst = make(map[string]Type, len(td.TypeParams))
			for _, tp := range td.TypeParams {
				tpSet[tp] = true
				subst[tp] = TypeAny
			}
			for i, f := range e.Fields {
				for _, declField := range td.Alias.Fields {
					if declField.Name == f.Name {
						unifyType(declField.Type, fieldTypes[i], tpSet, subst)
					}
				}
			}
		}
		expected := c.resolveTypeRefInMod(c.prog.TypeModule[td], td.Alias, td.Span, subst)
		expected.Name = td.Name
		expected.Module = c.prog.TypeModule[td]
		if len(td.TypeParams) > 0 {
			args := make([]Type, len(td.TypeParams))
			for i, tp := range td.TypeParams {
				args[i] = subst[tp]
			}
			expected.Args = args
		}
		seen := make(map[string]bool)
		for i, f := range e.Fields {
			ft := fieldTypes[i]
			seen[f.Name] = true
			if expected.Fields != nil {
				declT, exists := expected.Fields[f.Name]
				if !exists {
					c.errf(e.Span, "unknown field %q on type %q", f.Name, e.TypeName)
				} else if !c.assignable(ft, declT) {
					c.errf(f.Value.GetSpan(), "field %s.%s expects %s, got %s", e.TypeName, f.Name, declT.String(), ft.String())
				}
			}
		}
		for fname := range expected.Fields {
			if !seen[fname] {
				c.errf(e.Span, "missing required field %q in %s literal", fname, e.TypeName)
			}
		}
		if anyTainted {
			return TaintedOf(expected)
		}
		return expected

	case *ast.InterpStringExpr:
		anyTainted := false
		for _, part := range e.Parts {
			if c.checkExpr(part).Tainted {
				anyTainted = true
			}
		}
		if anyTainted {
			return TaintedOf(TypeStr)
		}
		return TypeStr

	case *ast.UnaryExpr:
		inner := c.checkExpr(e.Expr)
		switch e.Op {
		case "!":
			if inner.UnwrapTaint().Kind != "bool" && inner.Kind != "any" {
				c.errf(e.Span, "operator ! requires Bool, got %s", inner.String())
			}
			return TypeBool
		case "-":
			uk := inner.UnwrapTaint().Kind
			if uk != "int" && uk != "float" && uk != "duration" && uk != "cost" && uk != "any" {
				c.errf(e.Span, "unary operator - requires Int or Float, got %s", inner.String())
			}
			return inner
		default:
			return inner
		}

	case *ast.BinaryExpr:
		if e.Op == "|>" {
			left := c.checkExpr(e.Left)
			if call, ok := e.Right.(*ast.CallExpr); ok {
				args := make([]ast.Expr, 0, 1+len(call.Args))
				args = append(args, e.Left)
				args = append(args, call.Args...)
				synth := &ast.CallExpr{Callee: call.Callee, Args: args, Span: call.Span}
				t := c.checkCall(synth)
				if capDecl, used := c.prog.CallCaps[synth]; used {
					c.prog.CallCaps[call] = capDecl
				}
				if rc, used := c.prog.ResolvedCalls[synth]; used {
					c.prog.ResolvedCalls[call] = rc
				}
				return t
			}
			_ = left
			return c.checkExpr(e.Right)
		}
		lt := c.checkExpr(e.Left)
		rt := c.checkExpr(e.Right)
		tainted := lt.Tainted || rt.Tainted
		lu := lt.UnwrapTaint()
		ru := rt.UnwrapTaint()
		var res Type
		switch e.Op {
		case "==", "!=":
			if lu.Kind != "any" && ru.Kind != "any" && !(isNumericKind(lu.Kind) && isNumericKind(ru.Kind)) &&
				!c.assignable(lu, ru) && !c.assignable(ru, lu) {
				c.errf(e.Span, "cannot compare %s and %s with %s", lt.String(), rt.String(), e.Op)
			}
			res = TypeBool
		case "<", "<=", ">", ">=":
			orderedCompat := lu.Kind == "any" || ru.Kind == "any" ||
				(isNumericKind(lu.Kind) && isNumericKind(ru.Kind)) ||
				(lu.Kind == ru.Kind && (lu.Kind == "str" || lu.Kind == "duration" || lu.Kind == "cost"))
			if !orderedCompat {
				c.errf(e.Span, "operator %s requires comparable ordered operands (Int, Float, Str, Duration, Cost), got %s and %s", e.Op, lt.String(), rt.String())
			}
			res = TypeBool
		case "&&", "||":
			if (lu.Kind != "bool" && lu.Kind != "any") || (ru.Kind != "bool" && ru.Kind != "any") {
				c.errf(e.Span, "logical operator %s requires Bool operands, got %s and %s", e.Op, lt.String(), rt.String())
			}
			res = TypeBool
		case "..", "..=":
			if (lu.Kind != "int" && lu.Kind != "any") || (ru.Kind != "int" && ru.Kind != "any") {
				c.errf(e.Span, "range operator %s expects Int operands, got %s and %s", e.Op, lt.String(), rt.String())
			}
			res = ListOf(TypeInt)
		case "in":
			switch ru.Kind {
			case "list":
				if ru.Elem != nil && !c.assignable(lt.UnwrapTaint(), *ru.Elem) {
					c.errf(e.Span, "cannot test membership of %s in %s", lt.String(), rt.String())
				}
			case "map":
				if ru.Key != nil && !c.assignable(lt.UnwrapTaint(), *ru.Key) {
					c.errf(e.Span, "cannot test key membership of %s in %s", lt.String(), rt.String())
				}
			case "str":
				if lu.Kind != "str" && lu.Kind != "any" {
					c.errf(e.Span, "substring check with in expects Str, got %s", lt.String())
				}
			case "any":
			default:
				c.errf(e.Span, "operator in requires List, Map, or Str on right-hand side, got %s", rt.String())
			}
			return TypeBool
		case "+":
			if lu.Kind == "str" || ru.Kind == "str" {
				res = TypeStr
			} else if lu.Kind == "any" || ru.Kind == "any" {
				res = TypeAny
			} else if isNumericKind(lu.Kind) && isNumericKind(ru.Kind) {
				if lu.Kind == "float" || ru.Kind == "float" {
					res = TypeFloat
				} else {
					res = TypeInt
				}
			} else if lu.Kind == ru.Kind && (lu.Kind == "duration" || lu.Kind == "cost") {
				res = lu
			} else {
				c.errf(e.Span, "operator + cannot be applied to %s and %s", lt.String(), rt.String())
				res = TypeAny
			}
		case "-", "*", "/":
			if lu.Kind == "any" || ru.Kind == "any" {
				if lu.Kind == "float" || ru.Kind == "float" {
					res = TypeFloat
				} else if lu.Kind != "any" {
					res = lu
				} else {
					res = ru
				}
			} else if isNumericKind(lu.Kind) && isNumericKind(ru.Kind) {
				if lu.Kind == "float" || ru.Kind == "float" {
					res = TypeFloat
				} else {
					res = TypeInt
				}
			} else if lu.Kind == ru.Kind && (lu.Kind == "duration" || lu.Kind == "cost") {
				res = lu
			} else {
				c.errf(e.Span, "operator %s requires numeric operands, got %s and %s", e.Op, lt.String(), rt.String())
				res = TypeAny
			}
		case "%":
			if (lu.Kind != "int" && lu.Kind != "any") || (ru.Kind != "int" && ru.Kind != "any") {
				c.errf(e.Span, "operator %% requires Int operands, got %s and %s", lt.String(), rt.String())
			}
			res = TypeInt
		default:
			res = TypeAny
		}
		if tainted && res.Kind != "bool" {
			return TaintedOf(res)
		}
		return res

	case *ast.FieldExpr:
		targetT := c.checkExpr(e.Target)
		if targetT.Kind == "namespace" {
			return Type{Kind: "builtin", Name: targetT.Name + "." + e.Field}
		}
		if targetT.Kind == "module_prefix" {
			combined := targetT.Name + "." + e.Field
			if modPath, ok := c.resolveModuleAlias(combined); ok {
				return Type{Kind: "module_ns", Name: modPath}
			}
			if c.isModulePrefix(combined) {
				return Type{Kind: "module_prefix", Name: combined}
			}
			c.errf(e.Span, "unknown module %q", combined)
			return TypeAny
		}
		if targetT.Kind == "module_ns" {
			if qfn, ok := c.prog.QualifiedFunctions[targetT.Name+"."+e.Field]; ok {
				c.checkFuncDeclVisibility(qfn, e.Span)
				c.prog.ResolvedCalls[e] = c.prog.CanonicalFuncName(qfn)
				ft := c.funcDeclType(qfn)
				ft.Module = targetT.Name
				return ft
			}
			if qed, ok := c.prog.QualifiedEnums[targetT.Name+"."+e.Field]; ok {
				c.checkEnumDeclVisibility(qed, e.Span)
				return Type{Kind: "enum_type", Name: qed.Name, Module: targetT.Name}
			}
			c.errf(e.Span, "module %q has no exported member %q", targetT.Name, e.Field)
			return TypeAny
		}
		if targetT.Kind == "enum_type" {
			var ed *ast.EnumDecl
			if targetT.Module != "" {
				ed = c.prog.QualifiedEnums[targetT.Module+"."+targetT.Name]
			}
			if ed == nil {
				ed = c.resolveEnumByName(targetT.Name)
			}
			if ed != nil {
				c.checkEnumDeclVisibility(ed, e.Span)
				for _, v := range ed.Variants {
					if v.Name == e.Field {
						c.prog.ResolvedEnums[e] = c.prog.CanonicalEnumName(ed)
						args := make([]Type, len(ed.TypeParams))
						for i := range args {
							args[i] = TypeAny
						}
						return Type{Kind: "enum", Name: ed.Name, Module: c.prog.EnumModule[ed], Args: args}
					}
				}
				c.errf(e.Span, "enum %q has no variant %q", ed.Name, e.Field)
				return Type{Kind: "enum", Name: ed.Name, Module: c.prog.EnumModule[ed]}
			}
		}
		if targetT.Tainted {
			c.errf(e.Span, "cannot read field %q directly from tainted value of type %s without verify(...)", e.Field, targetT.String())
			return TaintedOf(TypeAny)
		}
		if targetT.Fields != nil {
			if ft, ok := targetT.Fields[e.Field]; ok {
				return ft
			}
			c.errf(e.Span, "type %s has no field %q", targetT.String(), e.Field)
		}
		return TypeAny

	case *ast.IndexExpr:
		targetT := c.checkExpr(e.Target)
		idxT := c.checkExpr(e.Index)
		unwrapped := targetT.UnwrapTaint()
		if unwrapped.Kind == "map" {
			if unwrapped.Elem != nil {
				if targetT.Tainted {
					return TaintedOf(*unwrapped.Elem)
				}
				return *unwrapped.Elem
			}
			return TypeAny
		}
		if idxT.UnwrapTaint().Kind != "int" && idxT.Kind != "any" {
			c.errf(e.Index.GetSpan(), "index must be Int, got %s", idxT.String())
		}
		if unwrapped.Kind == "list" && unwrapped.Elem != nil {
			if targetT.Tainted {
				return TaintedOf(*unwrapped.Elem)
			}
			return *unwrapped.Elem
		}
		if unwrapped.Kind == "str" {
			if targetT.Tainted {
				return TaintedOf(TypeStr)
			}
			return TypeStr
		}
		return TypeAny

	case *ast.CallExpr:
		return c.checkCall(e)

	case *ast.VerifyExpr:
		inner := c.checkExpr(e.Target)
		return inner.UnwrapTaint()

	case *ast.TryExpr:
		inner := c.checkExpr(e.Target)
		unwrapped := inner.UnwrapTaint()
		if unwrapped.Kind != "enum" || (unwrapped.Name != "Result" && unwrapped.Name != "Option") {
			c.errf(e.Span, "operator ? expects Result<T, E> or Option<T>, got %s", inner.String())
			return TypeAny
		}
		if c.currentFunc == nil {
			return TypeAny
		}
		fnRet := c.resolveTypeRefWithSubst(c.currentFunc.ReturnType, c.currentFunc.Span, nil).UnwrapTaint()
		if fnRet.Kind != "enum" || fnRet.Name != unwrapped.Name {
			c.errf(e.Span, "operator ? on %s requires enclosing function %q to return %s, got %s", unwrapped.Name, c.currentFunc.Name, unwrapped.Name, fnRet.String())
		} else if unwrapped.Name == "Result" && len(unwrapped.Args) >= 2 && len(fnRet.Args) >= 2 {
			if !c.assignable(unwrapped.Args[1], fnRet.Args[1]) {
				c.errf(e.Span, "operator ? error type %s cannot convert to %s", unwrapped.Args[1].String(), fnRet.Args[1].String())
			}
		}
		okType := TypeAny
		if len(unwrapped.Args) >= 1 {
			okType = unwrapped.Args[0]
		}
		if inner.Tainted {
			return TaintedOf(okType)
		}
		return okType

	case *ast.IfExpr:
		wantValue := !c.stmtDiscard
		condT := c.checkExpr(e.Cond)
		if condT.UnwrapTaint().Kind != "bool" && condT.Kind != "any" {
			c.errf(e.Cond.GetSpan(), "if condition must be Bool, got %s", condT.String())
		}
		savedEnv := c.cloneEnv()
		if len(e.Else) == 0 {
			c.checkBlock(e.Then, false)
			c.env = savedEnv
			if wantValue {
				c.errf(e.Span, "if expression used as a value must have an else branch")
			}
			return TypeVoid
		}
		thenT, thenTerm := c.checkBlock(e.Then, wantValue)
		c.env = savedEnv
		elseT, elseTerm := c.checkBlock(e.Else, wantValue)
		c.env = savedEnv
		if !wantValue {
			return TypeVoid
		}
		if thenTerm && !elseTerm {
			return elseT
		}
		if !thenTerm && elseTerm {
			return thenT
		}
		unified, ok := c.unifyTypesStrict(thenT, elseT)
		if !ok {
			c.errf(e.Span, "if branches have incompatible types: %s and %s", thenT.String(), elseT.String())
			return TypeAny
		}
		return unified

	case *ast.MatchExpr:
		wantValue := !c.stmtDiscard
		subjT := c.checkExpr(e.Subject)
		subjUnwrapped := subjT.UnwrapTaint()
		var enumDecl *ast.EnumDecl
		if subjUnwrapped.Kind == "enum" {
			if subjUnwrapped.Module != "" {
				enumDecl = c.prog.QualifiedEnums[subjUnwrapped.Module+"."+subjUnwrapped.Name]
			}
			if enumDecl == nil {
				enumDecl = c.resolveEnumByName(subjUnwrapped.Name)
			}
			if enumDecl != nil {
				c.prog.ResolvedEnums[e] = c.prog.CanonicalEnumName(enumDecl)
			}
		}
		coveredVariants := make(map[string]bool)
		hasWildcard := false
		coveredTrue := false
		coveredFalse := false

		res := TypeVoid
		haveRes := false
		divRes := TypeVoid
		haveDiv := false
		for _, arm := range e.Arms {
			saved := c.cloneEnv()
			if arm.Pattern == "_" {
				if arm.Guard == nil {
					hasWildcard = true
				}
			} else if enumDecl != nil && arm.LitKind == "" {
				if arm.EnumName != "" {
					patEnum := c.resolveEnumByName(arm.EnumName)
					if patEnum == nil || patEnum != enumDecl {
						c.errf(arm.Span, "match pattern enum %q does not match subject enum %q", arm.EnumName, enumDecl.Name)
					}
				}
				var matchedVariant *ast.EnumVariant
				for idx := range enumDecl.Variants {
					if enumDecl.Variants[idx].Name == arm.Pattern {
						matchedVariant = &enumDecl.Variants[idx]
						break
					}
				}
				if matchedVariant == nil {
					if arm.EnumName == "" && len(arm.Binds) == 0 && len(arm.Pattern) > 0 && (arm.Pattern[0] >= 'a' && arm.Pattern[0] <= 'z') {
						c.env[arm.Pattern] = subjT
						if arm.Guard == nil {
							hasWildcard = true
						}
					} else {
						c.errf(arm.Span, "enum %q has no variant %q", enumDecl.Name, arm.Pattern)
					}
				} else {
					if arm.Guard == nil {
						coveredVariants[matchedVariant.Name] = true
					}
					armSubst := make(map[string]Type)
					if len(enumDecl.TypeParams) > 0 {
						unwrappedSubj := subjT.UnwrapTaint()
						for ti, tp := range enumDecl.TypeParams {
							if ti < len(unwrappedSubj.Args) {
								armSubst[tp] = unwrappedSubj.Args[ti]
							} else {
								armSubst[tp] = TypeAny
							}
						}
					}
					binds := arm.Binds
					if len(binds) == 0 && arm.Bind != "" {
						binds = []string{arm.Bind}
					}
					for bi, bname := range binds {
						bt := TypeAny
						if bi < len(matchedVariant.Fields) {
							bt = c.resolveTypeRefWithSubst(matchedVariant.Fields[bi], arm.Span, armSubst)
						}
						if subjT.Tainted {
							bt = TaintedOf(bt)
						}
						c.env[bname] = bt
					}
				}
			} else if arm.LitKind == "" {
				if len(arm.Binds) > 0 {
					for _, bname := range arm.Binds {
						c.env[bname] = TypeAny
					}
				} else if arm.Pattern != "" {
					c.env[arm.Pattern] = subjT
					if arm.Guard == nil {
						hasWildcard = true
					}
				}
			} else {
				if arm.Guard == nil && arm.LitKind == "bool" {
					if arm.Pattern == "true" {
						coveredTrue = true
					} else if arm.Pattern == "false" {
						coveredFalse = true
					}
				}
				for _, bname := range arm.Binds {
					c.env[bname] = TypeAny
				}
			}
			if arm.Guard != nil {
				gt := c.checkExpr(arm.Guard)
				if gt.UnwrapTaint().Kind != "bool" && gt.Kind != "any" {
					c.errf(arm.Guard.GetSpan(), "match guard expects Bool, got %s", gt.String())
				}
			}

			var at Type
			armDiv := false
			if len(arm.Stmts) > 0 {
				at, armDiv = c.checkBlock(arm.Stmts, wantValue)
			} else if wantValue {
				at = c.checkExpr(arm.Body)
			} else {
				at = c.checkExprWithMode(arm.Body, false)
			}
			if wantValue {
				if armDiv {
					if !haveDiv {
						divRes = at
						haveDiv = true
					} else if merged, ok := c.unifyTypesStrict(divRes, at); ok {
						divRes = merged
					}
				} else if !haveRes {
					res = at
					haveRes = true
				} else {
					merged, ok := c.unifyTypesStrict(res, at)
					if !ok {
						c.errf(arm.Span, "match arm type %s is incompatible with previous arm type %s", at.String(), res.String())
					} else {
						res = merged
					}
				}
			}
			c.env = saved
		}
		if wantValue && !haveRes && haveDiv {
			res = divRes
		}

		if enumDecl != nil && !hasWildcard {
			var missing []string
			for _, v := range enumDecl.Variants {
				if !coveredVariants[v.Name] {
					missing = append(missing, v.Name)
				}
			}
			if len(missing) > 0 {
				c.errf(e.Span, "non-exhaustive match on enum %q: missing variant(s) [%s]", enumDecl.Name, strings.Join(missing, ", "))
			}
		} else if enumDecl == nil && !hasWildcard && len(e.Arms) > 0 {
			subjKind := subjT.UnwrapTaint().Kind
			if subjKind == "any" || (subjKind == "bool" && coveredTrue && coveredFalse) {
				// Covered dynamically or both Bool literals unguarded.
			} else {
				c.errf(e.Span, "non-exhaustive match on %s: missing unguarded fallback arm '_'", subjT.String())
			}
		}
		return res

	default:
		return TypeAny
	}
}

func (c *checker) checkCallFuncType(call *ast.CallExpr, fnType Type, argTypes []Type, label string) Type {
	unwrapped := fnType.UnwrapTaint()
	if unwrapped.Kind == "any" {
		if fnType.Tainted {
			return TaintedOf(TypeAny)
		}
		return TypeAny
	}
	if unwrapped.Kind != "func" {
		c.errf(call.Span, "cannot call non-function value %s of type %s", label, fnType.String())
		return TypeAny
	}
	if len(unwrapped.Params) > 0 || unwrapped.Return != nil {
		if len(argTypes) != len(unwrapped.Params) {
			c.errf(call.Span, "function value %s expects %d arguments, got %d", label, len(unwrapped.Params), len(argTypes))
		} else {
			for i, pt := range unwrapped.Params {
				if !c.assignable(argTypes[i], pt) {
					c.errf(call.Args[i].GetSpan(), "argument %d of %s expects %s, got %s", i+1, label, pt.String(), argTypes[i].String())
				}
			}
		}
	}
	ret := TypeAny
	if unwrapped.Return != nil {
		ret = *unwrapped.Return
	}
	if fnType.Tainted {
		return TaintedOf(ret)
	}
	return ret
}

func (c *checker) checkCall(call *ast.CallExpr) Type {
	name := calleeName(call.Callee)

	if name == "" {
		calleeT := c.checkExpr(call.Callee)
		argTypes := make([]Type, len(call.Args))
		for i, arg := range call.Args {
			argTypes[i] = c.checkExpr(arg)
		}
		c.prog.DynamicCalls[call] = true
		return c.checkCallFuncType(call, calleeT, argTypes, "<expr>")
	}

	// Enum variant constructor: e.g. Outcome.Ok(...) or core.Option.Some(...)
	if lastDot := strings.LastIndexByte(name, '.'); lastDot > 0 {
		enumRef, variant := name[:lastDot], name[lastDot+1:]
		if ed := c.resolveEnumByName(enumRef); ed != nil {
			c.checkEnumDeclVisibility(ed, call.Span)
			c.prog.ResolvedCalls[call] = c.prog.CanonicalEnumName(ed) + "." + variant
			argTypes := make([]Type, len(call.Args))
			for i, arg := range call.Args {
				argTypes[i] = c.checkExpr(arg)
			}
			tpSet := make(map[string]bool, len(ed.TypeParams))
			enumSubst := make(map[string]Type, len(ed.TypeParams))
			for _, tp := range ed.TypeParams {
				tpSet[tp] = true
				enumSubst[tp] = TypeAny
			}
			for _, v := range ed.Variants {
				if v.Name == variant {
					if len(argTypes) != len(v.Fields) {
						c.errf(call.Span, "variant %s.%s expects %d argument(s), got %d", ed.Name, variant, len(v.Fields), len(argTypes))
					} else {
						for i, ftRef := range v.Fields {
							if len(ed.TypeParams) > 0 {
								unifyType(ftRef, argTypes[i], tpSet, enumSubst)
							}
						}
						for i, ftRef := range v.Fields {
							ft := c.resolveTypeRefInMod(c.prog.EnumModule[ed], ftRef, call.Span, enumSubst)
							if !c.assignable(argTypes[i], ft) {
								c.errf(call.Args[i].GetSpan(), "variant %s.%s argument %d expects %s, got %s", ed.Name, variant, i+1, ft.String(), argTypes[i].String())
							}
						}
					}
					args := make([]Type, len(ed.TypeParams))
					for i, tp := range ed.TypeParams {
						args[i] = enumSubst[tp]
					}
					return Type{Kind: "enum", Name: ed.Name, Args: args}
				}
			}
			c.errf(call.Span, "enum %q has no variant %q", ed.Name, variant)
			return Type{Kind: "enum", Name: ed.Name}
		}
	}

	// Check args eagerly
	argTypes := make([]Type, len(call.Args))
	for i, arg := range call.Args {
		argTypes[i] = c.checkExpr(arg)
	}

	// Calling a locally bound closure/function value
	if localT, isLocal := c.env[name]; isLocal && localT.Kind == "func" {
		return c.checkCallFuncType(call, localT, argTypes, fmt.Sprintf("%q", name))
	}

	builtinName := name
	if lastDot := strings.LastIndexByte(name, '.'); lastDot > 0 {
		modAlias, fnPart := name[:lastDot], name[lastDot+1:]
		if modPath, ok := c.resolveModuleAlias(modAlias); ok && modPath == "std.core" {
			switch fnPart {
			case "str_len", "to_str", "contains_str", "json_encode_value", "console_print":
				builtinName = fnPart
				c.prog.ResolvedCalls[call] = fnPart
			}
		}
	}

	// Pure built-in functions and higher-order collection combinators
	switch builtinName {
	case "len", "str_len":
		if len(argTypes) != 1 {
			c.errf(call.Span, "%s expects 1 argument, got %d", builtinName, len(argTypes))
		}
		return TypeInt
	case "str", "to_str":
		if len(argTypes) != 1 {
			c.errf(call.Span, "%s expects 1 argument, got %d", builtinName, len(argTypes))
			return TypeStr
		}
		if argTypes[0].Tainted {
			return TaintedOf(TypeStr)
		}
		return TypeStr
	case "int":
		return TypeInt
	case "float":
		return TypeFloat
	case "unique", "sort", "reverse":
		if len(argTypes) == 1 {
			return argTypes[0]
		}
		return ListOf(TypeAny)
	case "push", "concat":
		if len(argTypes) > 0 {
			return argTypes[0]
		}
		return ListOf(TypeAny)
	case "slice":
		if len(argTypes) > 0 {
			return argTypes[0]
		}
		return TypeAny
	case "range":
		return ListOf(TypeInt)
	case "sum":
		if len(argTypes) > 0 && argTypes[0].Tainted {
			return TaintedOf(TypeInt)
		}
		return TypeInt
	case "min", "max":
		if len(argTypes) > 0 && argTypes[0].Elem != nil {
			return *argTypes[0].Elem
		}
		return TypeInt
	case "join", "trim", "replace", "lower", "upper":
		if len(argTypes) > 0 && argTypes[0].Tainted {
			return TaintedOf(TypeStr)
		}
		return TypeStr
	case "split":
		if len(argTypes) > 0 && argTypes[0].Tainted {
			return TaintedOf(ListOf(TypeStr))
		}
		return ListOf(TypeStr)
	case "starts_with", "ends_with", "contains", "contains_str", "has_key":
		return TypeBool
	case "keys":
		return ListOf(TypeStr)
	case "values":
		if len(argTypes) > 0 && argTypes[0].UnwrapTaint().Elem != nil {
			return ListOf(*argTypes[0].UnwrapTaint().Elem)
		}
		return ListOf(TypeAny)
	case "merge":
		if len(argTypes) > 0 {
			return argTypes[0]
		}
		return MapOf(TypeStr, TypeAny)
	case "sha256":
		if len(argTypes) > 0 && argTypes[0].Tainted {
			return TaintedOf(TypeStr)
		}
		return TypeStr
	case "json_encode", "json_encode_value":
		if len(argTypes) > 0 && argTypes[0].Tainted {
			return TaintedOf(TypeStr)
		}
		return TypeStr
	case "json_decode":
		if len(argTypes) > 0 && argTypes[0].Tainted {
			return TaintedOf(TypeAny)
		}
		return TypeAny
	case "map":
		if len(argTypes) < 2 {
			c.errf(call.Span, "map expects (list, fn)")
			return ListOf(TypeAny)
		}
		resElem := TypeAny
		if argTypes[1].Kind == "func" && argTypes[1].Return != nil {
			resElem = *argTypes[1].Return
		}
		res := ListOf(resElem.UnwrapTaint())
		if argTypes[0].Tainted || resElem.Tainted {
			return TaintedOf(res)
		}
		return res
	case "filter":
		if len(argTypes) < 2 {
			c.errf(call.Span, "filter expects (list, predicate)")
			return ListOf(TypeAny)
		}
		return argTypes[0]
	case "fold":
		if len(argTypes) < 3 {
			c.errf(call.Span, "fold expects (list, init, reducer)")
			return TypeAny
		}
		res := argTypes[1]
		if argTypes[2].Kind == "func" && argTypes[2].Return != nil && argTypes[2].Return.Kind != "any" {
			res = *argTypes[2].Return
		}
		if argTypes[0].Tainted && !res.Tainted {
			return TaintedOf(res)
		}
		return res
	case "any", "all":
		return TypeBool
	case "assert":
		if len(argTypes) < 1 || len(argTypes) > 2 {
			c.errf(call.Span, "assert expects 1 or 2 arguments")
		} else if argTypes[0].UnwrapTaint().Kind != "bool" && argTypes[0].Kind != "any" {
			c.errf(call.Args[0].GetSpan(), "assert condition must be Bool, got %s", argTypes[0].String())
		}
		return TypeVoid
	case "assert_eq":
		if len(argTypes) != 2 {
			c.errf(call.Span, "assert_eq expects 2 arguments")
		}
		return TypeVoid
	}

	// Built-in effectful host primitives
	switch builtinName {
	case "io.print", "io.println", "console_print":
		c.requireEffect(call, []string{"io.write", "io.print", "io"}, false)
		c.rejectTaintedArgs(call, argTypes, builtinName)
		return TypeVoid
	case "net.fetch":
		c.requireEffect(call, []string{"net.read", "net"}, true)
		c.rejectTaintedArgs(call, argTypes, name)
		return TaintedOf(TypeStr)
	case "net.search":
		c.requireEffect(call, []string{"net.read", "net"}, true)
		c.rejectTaintedArgs(call, argTypes, name)
		if _, hasHit := c.prog.Types["SearchHit"]; hasHit {
			return TaintedOf(ListOf(c.resolveTypeRef(c.prog.Types["SearchHit"].Alias, call.Span)))
		}
		return TaintedOf(ListOf(TypeAny))
	case "fs.read":
		c.requireEffect(call, []string{"fs.read", "fs"}, true)
		c.rejectTaintedArgs(call, argTypes, name)
		return TypeStr
	case "fs.exists":
		c.requireEffect(call, []string{"fs.read", "fs"}, true)
		c.rejectTaintedArgs(call, argTypes, name)
		return TypeBool
	case "fs.list":
		c.requireEffect(call, []string{"fs.read", "fs"}, true)
		c.rejectTaintedArgs(call, argTypes, name)
		return ListOf(TypeStr)
	case "fs.write":
		capDecl := c.requireEffect(call, []string{"fs.write", "fs"}, false)
		if capDecl != nil && RiskRank(capDecl.Risk) < RiskRank("mutate") {
			c.errf(call.Span, "fs.write requires capability with risk mutate or danger, got %q (%s)", capDecl.Name, capDecl.Risk)
		}
		c.rejectTaintedArgs(call, argTypes, name)
		return TypeVoid
	case "memory.read":
		c.requireEffect(call, []string{"memory.read", "memory"}, true)
		c.rejectTaintedArgs(call, argTypes, name)
		return TypeStr
	case "memory.list":
		c.requireEffect(call, []string{"memory.read", "memory"}, true)
		c.rejectTaintedArgs(call, argTypes, name)
		return ListOf(TypeStr)
	case "memory.write":
		c.requireEffect(call, []string{"memory.write", "memory"}, false)
		c.rejectTaintedArgs(call, argTypes, name)
		return TypeVoid
	case "shell.exec":
		capDecl := c.requireEffect(call, []string{"shell.exec", "proc.exec", "danger"}, false)
		if capDecl != nil && capDecl.Risk != "danger" {
			c.errf(call.Span, "shell.exec requires danger risk capability")
		}
		c.rejectTaintedArgs(call, argTypes, name)
		return TypeStr
	case "workspace.read_lines":
		c.requireEffect(call, []string{"fs.read", "fs"}, true)
		c.rejectTaintedArgs(call, argTypes, name)
		return ListOf(TypeStr)
	case "workspace.patch":
		capDecl := c.requireEffect(call, []string{"fs.write", "fs"}, false)
		if capDecl != nil && RiskRank(capDecl.Risk) < RiskRank("mutate") {
			c.errf(call.Span, "workspace.patch requires capability with risk mutate or danger, got %q (%s)", capDecl.Name, capDecl.Risk)
		}
		c.rejectTaintedArgs(call, argTypes, name)
		return TypeStr
	case "agent.run":
		if !c.currentFunc.Effectful && !c.currentFunc.Workflow {
			c.errf(call.Span, "agent.run is effectful and cannot be called inside pure fn %q", c.currentFunc.Name)
			return TypeStr
		}
		if len(call.Args) < 2 {
			c.errf(call.Span, "agent.run expects at least (agent, input), got %d arguments", len(call.Args))
			return TypeStr
		}
		ident, ok := call.Args[0].(*ast.IdentExpr)
		if !ok {
			c.errf(call.Args[0].GetSpan(), "first argument to agent.run must be a declared agent name")
			return TypeStr
		}
		ag := c.lookupAgent(ident.Name)
		if ag == nil {
			c.errf(call.Args[0].GetSpan(), "unknown agent %q", ident.Name)
			return TypeStr
		}
		for _, capName := range ag.Caps {
			capDecl, granted := c.grantedCaps[capName]
			if !granted {
				c.errf(call.Span, "caller %q cannot run agent %q without capability %q", c.currentFunc.Name, ag.Name, capName)
			} else if _, set := c.prog.CallCaps[call]; !set {
				c.prog.CallCaps[call] = capDecl
			}
		}
		c.rejectTaintedArgs(call, argTypes[1:], "agent.run")
		return TypeStr
	}

	// User-declared function (`fn`, `fx`, `workflow`), including module-qualified imports.
	target, ok, errMsg := c.resolveFuncTarget(name)
	if !ok {
		if fe, isField := call.Callee.(*ast.FieldExpr); isField && errMsg == "" {
			if _, isLocalBase := c.env[rootIdentName(fe.Target)]; isLocalBase {
				fieldType := c.checkExpr(fe)
				c.prog.DynamicCalls[call] = true
				return c.checkCallFuncType(call, fieldType, argTypes, fmt.Sprintf("%q", name))
			}
		}
		if errMsg != "" {
			c.errf(call.Span, "%s", errMsg)
		} else {
			c.errf(call.Span, "undefined function %q", name)
		}
		return TypeAny
	}
	c.prog.ResolvedCalls[call] = c.prog.CanonicalFuncName(target)
	c.checkFuncDeclVisibility(target, call.Span)

	if (target.Effectful || target.Workflow) && !c.currentFunc.Effectful && !c.currentFunc.Workflow {
		c.errf(call.Span, "pure fn %q cannot call effectful function %q", c.currentFunc.Name, target.Name)
	}

	if c.currentFunc.Speculatable && (target.Effectful || target.Workflow) && !target.Speculatable {
		c.errf(call.Span, "speculatable fx %q cannot call non-speculatable %q", c.currentFunc.Name, target.Name)
	}

	for _, reqCap := range target.Caps {
		capDecl, granted := c.grantedCaps[reqCap]
		if !granted {
			c.errf(call.Span, "call to %q requires capability %q not granted by %q", target.Name, reqCap, c.currentFunc.Name)
		} else {
			c.prog.CallCaps[call] = capDecl
		}
	}

	fnTPs := make(map[string]bool, len(target.TypeParams))
	fnSubst := make(map[string]Type, len(target.TypeParams))
	for _, tp := range target.TypeParams {
		fnTPs[tp] = true
		fnSubst[tp] = TypeAny
	}
	if len(call.Args) != len(target.Params) {
		c.errf(call.Span, "call to %q expects %d arguments, got %d", target.Name, len(target.Params), len(call.Args))
	} else {
		if len(target.TypeParams) > 0 {
			for i, param := range target.Params {
				unifyType(param.Type, argTypes[i], fnTPs, fnSubst)
			}
		}
		for i, param := range target.Params {
			pt := c.resolveTypeRefInMod(c.prog.FuncModule[target], param.Type, param.Span, fnSubst)
			if !c.assignable(argTypes[i], pt) {
				c.errf(call.Args[i].GetSpan(), "argument %q of %q expects %s, got %s", param.Name, target.Name, pt.String(), argTypes[i].String())
			}
		}
	}

	return c.resolveTypeRefInMod(c.prog.FuncModule[target], target.ReturnType, target.Span, fnSubst)
}

func (c *checker) requireEffect(call *ast.CallExpr, accepted []string, readSafe bool) *ast.CapDecl {
	if !c.currentFunc.Effectful && !c.currentFunc.Workflow {
		c.errf(call.Span, "pure fn %q cannot invoke effectful operation", c.currentFunc.Name)
		return nil
	}
	for _, capDecl := range c.grantedCaps {
		for _, want := range accepted {
			if capDecl.Effect == want {
				if c.currentFunc.Speculatable && !readSafe {
					c.errf(call.Span, "speculatable fx %q cannot perform non-read operation via %q", c.currentFunc.Name, capDecl.Name)
				}
				c.prog.CallCaps[call] = capDecl
				return capDecl
			}
		}
	}
	c.errf(call.Span, "operation requires one of effects [%s], none granted in %q", strings.Join(accepted, ", "), c.currentFunc.Name)
	return nil
}

func (c *checker) rejectTaintedArgs(call *ast.CallExpr, argTypes []Type, op string) {
	for i, at := range argTypes {
		if at.Tainted {
			c.errf(call.Args[i].GetSpan(), "tainted value (%s) passed into %s without verify(...)", at.String(), op)
		}
	}
}

func (c *checker) resolveTypeRef(ref ast.TypeRef, span lexer.Span) Type {
	return c.resolveTypeRefWithSubst(ref, span, nil)
}

func (c *checker) resolveTypeRefInMod(mod string, ref ast.TypeRef, span lexer.Span, subst map[string]Type) Type {
	saved := c.overrideMod
	if mod != "" {
		c.overrideMod = mod
	}
	t := c.resolveTypeRefWithSubst(ref, span, subst)
	c.overrideMod = saved
	return t
}

func (c *checker) resolveTypeRefWithSubst(ref ast.TypeRef, span lexer.Span, subst map[string]Type) Type {
	if ref.IsFunc {
		params := make([]Type, len(ref.Params))
		for i, p := range ref.Params {
			params[i] = c.resolveTypeRefWithSubst(p, span, subst)
		}
		ret := TypeVoid
		if ref.Return != nil {
			ret = c.resolveTypeRefWithSubst(*ref.Return, span, subst)
		}
		return FuncOf(params, ret)
	}
	if subst != nil {
		if t, ok := subst[ref.Name]; ok {
			return t
		}
	}
	if c.typeParams != nil && c.typeParams[ref.Name] {
		return Type{Kind: "typevar", Name: ref.Name}
	}
	switch ref.Name {
	case "", "Void", "Unit":
		return TypeVoid
	case "Int":
		return TypeInt
	case "Float":
		return TypeFloat
	case "Str":
		return TypeStr
	case "Bool":
		return TypeBool
	case "Duration":
		return TypeDuration
	case "Cost":
		return TypeCost
	case "Any":
		return TypeAny
	case "List":
		if len(ref.Args) == 1 {
			return ListOf(c.resolveTypeRefWithSubst(ref.Args[0], span, subst))
		}
		return ListOf(TypeAny)
	case "Map":
		if len(ref.Args) == 2 {
			return MapOf(c.resolveTypeRefWithSubst(ref.Args[0], span, subst), c.resolveTypeRefWithSubst(ref.Args[1], span, subst))
		}
		return MapOf(TypeStr, TypeAny)
	case "Tainted":
		if len(ref.Args) == 1 {
			return TaintedOf(c.resolveTypeRefWithSubst(ref.Args[0], span, subst))
		}
		return TaintedOf(TypeAny)
	case "Record", "Struct":
		fields := make(map[string]Type, len(ref.Fields))
		for _, f := range ref.Fields {
			fields[f.Name] = c.resolveTypeRefWithSubst(f.Type, f.Span, subst)
		}
		return Type{Kind: "struct", Name: "Record", Fields: fields}
	default:
		if td := c.resolveTypeByName(ref.Name); td != nil {
			c.checkTypeDeclVisibility(td, span)
			if len(td.TypeParams) == 0 && len(ref.Args) > 0 {
				c.errf(span, "type %q does not accept type arguments", td.Name)
			} else if len(td.TypeParams) > 0 && len(ref.Args) > 0 && len(ref.Args) != len(td.TypeParams) {
				c.errf(span, "type %q expects %d type argument(s), got %d", td.Name, len(td.TypeParams), len(ref.Args))
			}
			childSubst := make(map[string]Type, len(td.TypeParams))
			args := make([]Type, len(td.TypeParams))
			for i, tp := range td.TypeParams {
				at := TypeAny
				if i < len(ref.Args) {
					at = c.resolveTypeRefWithSubst(ref.Args[i], span, subst)
				}
				childSubst[tp] = at
				args[i] = at
			}
			t := c.resolveTypeRefInMod(c.prog.TypeModule[td], td.Alias, td.Span, childSubst)
			t.Name = td.Name
			t.Module = c.prog.TypeModule[td]
			t.Args = args
			return t
		}
		if ed := c.resolveEnumByName(ref.Name); ed != nil {
			c.checkEnumDeclVisibility(ed, span)
			if len(ed.TypeParams) == 0 && len(ref.Args) > 0 {
				c.errf(span, "enum %q does not accept type arguments", ed.Name)
			} else if len(ed.TypeParams) > 0 && len(ref.Args) > 0 && len(ref.Args) != len(ed.TypeParams) {
				c.errf(span, "enum %q expects %d type argument(s), got %d", ed.Name, len(ed.TypeParams), len(ref.Args))
			}
			args := make([]Type, len(ed.TypeParams))
			for i := range ed.TypeParams {
				if i < len(ref.Args) {
					args[i] = c.resolveTypeRefWithSubst(ref.Args[i], span, subst)
				} else {
					args[i] = TypeAny
				}
			}
			return Type{Kind: "enum", Name: ed.Name, Module: c.prog.EnumModule[ed], Args: args}
		}
		c.errf(span, "unknown type %q", ref.Name)
		return TypeAny
	}
}

func (c *checker) resolveModuleAlias(alias string) (string, bool) {
	if c.currentFile == nil || c.prog.FileAliases == nil {
		return "", false
	}
	aliases := c.prog.FileAliases[c.currentFile]
	if aliases == nil {
		return "", false
	}
	modPath, ok := aliases[alias]
	return modPath, ok
}

func (c *checker) isModulePrefix(prefix string) bool {
	if c.currentFile == nil || c.prog.FileAliases == nil {
		return false
	}
	aliases := c.prog.FileAliases[c.currentFile]
	dotPrefix := prefix + "."
	for modPath := range aliases {
		if strings.HasPrefix(modPath, dotPrefix) {
			return true
		}
	}
	return false
}

func (c *checker) resolveEnumByName(name string) *ast.EnumDecl {
	if dot := strings.LastIndexByte(name, '.'); dot > 0 {
		modAlias, enumName := name[:dot], name[dot+1:]
		if modPath, ok := c.resolveModuleAlias(modAlias); ok {
			return c.prog.QualifiedEnums[modPath+"."+enumName]
		}
		if qed, ok := c.prog.QualifiedEnums[name]; ok {
			return qed
		}
		return nil
	}
	if c.overrideMod != "" {
		if qed, ok := c.prog.QualifiedEnums[c.overrideMod+"."+name]; ok {
			return qed
		}
	}
	if c.currentFile != nil {
		if curMod := moduleNameOfFile(c.currentFile); curMod != "" {
			if qed, ok := c.prog.QualifiedEnums[curMod+"."+name]; ok {
				return qed
			}
		}
	}
	if !c.prog.EnumAmb[name] {
		if ed, ok := c.prog.Enums[name]; ok {
			return ed
		}
		return nil
	}
	if c.currentFile != nil {
		var pubMatch *ast.EnumDecl
		var privMatch *ast.EnumDecl
		for _, imp := range c.currentFile.Imports {
			if qed, ok := c.prog.QualifiedEnums[imp.Path+"."+name]; ok {
				if qed.Pub {
					if pubMatch != nil && pubMatch != qed {
						return nil
					}
					pubMatch = qed
				} else if privMatch == nil {
					privMatch = qed
				}
			}
		}
		if pubMatch != nil {
			return pubMatch
		}
		return privMatch
	}
	return nil
}

func (c *checker) resolveTypeByName(name string) *ast.TypeDecl {
	if dot := strings.LastIndexByte(name, '.'); dot > 0 {
		modAlias, typeName := name[:dot], name[dot+1:]
		if modPath, ok := c.resolveModuleAlias(modAlias); ok {
			return c.prog.QualifiedTypes[modPath+"."+typeName]
		}
		if qtd, ok := c.prog.QualifiedTypes[name]; ok {
			return qtd
		}
		return nil
	}
	if c.overrideMod != "" {
		if qtd, ok := c.prog.QualifiedTypes[c.overrideMod+"."+name]; ok {
			return qtd
		}
	}
	if c.currentFile != nil {
		if curMod := moduleNameOfFile(c.currentFile); curMod != "" {
			if qtd, ok := c.prog.QualifiedTypes[curMod+"."+name]; ok {
				return qtd
			}
		}
	}
	if !c.prog.TypeAmb[name] {
		if td, ok := c.prog.Types[name]; ok {
			return td
		}
		return nil
	}
	if c.currentFile != nil {
		var pubMatch *ast.TypeDecl
		var privMatch *ast.TypeDecl
		for _, imp := range c.currentFile.Imports {
			if qtd, ok := c.prog.QualifiedTypes[imp.Path+"."+name]; ok {
				if qtd.Pub {
					if pubMatch != nil && pubMatch != qtd {
						return nil
					}
					pubMatch = qtd
				} else if privMatch == nil {
					privMatch = qtd
				}
			}
		}
		if pubMatch != nil {
			return pubMatch
		}
		return privMatch
	}
	return nil
}

func unifyType(param ast.TypeRef, arg Type, typeParams map[string]bool, subst map[string]Type) {
	unwrapped := arg.UnwrapTaint()
	if param.IsFunc {
		if unwrapped.Kind == "func" {
			if len(param.Params) == len(unwrapped.Params) {
				for i, pt := range param.Params {
					unifyType(pt, unwrapped.Params[i], typeParams, subst)
				}
			}
			if param.Return != nil && unwrapped.Return != nil {
				unifyType(*param.Return, *unwrapped.Return, typeParams, subst)
			}
		}
		return
	}
	if param.Name == "" {
		return
	}
	if typeParams[param.Name] {
		if prev, exists := subst[param.Name]; !exists || prev.Kind == "any" {
			subst[param.Name] = arg
		}
		return
	}
	switch param.Name {
	case "List":
		if len(param.Args) == 1 && unwrapped.Kind == "list" && unwrapped.Elem != nil {
			unifyType(param.Args[0], *unwrapped.Elem, typeParams, subst)
		}
	case "Map":
		if len(param.Args) == 2 && unwrapped.Kind == "map" {
			if unwrapped.Key != nil {
				unifyType(param.Args[0], *unwrapped.Key, typeParams, subst)
			}
			if unwrapped.Elem != nil {
				unifyType(param.Args[1], *unwrapped.Elem, typeParams, subst)
			}
		}
	case "Tainted":
		if len(param.Args) == 1 {
			unifyType(param.Args[0], unwrapped, typeParams, subst)
		}
	default:
		if len(param.Args) > 0 && len(param.Args) == len(unwrapped.Args) {
			for i, pa := range param.Args {
				unifyType(pa, unwrapped.Args[i], typeParams, subst)
			}
		}
	}
}

func (c *checker) assignable(from, to Type) bool {
	if from.Tainted && !to.Tainted {
		return false
	}
	if from.Tainted && to.Tainted {
		return c.assignable(from.UnwrapTaint(), to.UnwrapTaint())
	}
	if !from.Tainted && to.Tainted {
		return c.assignable(from, to.UnwrapTaint())
	}
	if from.Kind == "any" || to.Kind == "any" {
		return true
	}
	if from.Kind == "typevar" || to.Kind == "typevar" {
		return from.Kind == to.Kind && from.Name == to.Name
	}
	if from.Kind == "list" && to.Kind == "list" {
		if from.Elem == nil || to.Elem == nil {
			return true
		}
		return c.assignable(*from.Elem, *to.Elem)
	}
	if from.Kind == "map" && to.Kind == "map" {
		if from.Key == nil || to.Key == nil || from.Elem == nil || to.Elem == nil {
			return true
		}
		return c.assignable(*from.Key, *to.Key) && c.assignable(*from.Elem, *to.Elem)
	}
	if from.Kind == "struct" && to.Kind == "struct" {
		if from.Name != to.Name {
			return from.Name == "Record" || to.Name == "Record" || from.Name == "Struct" || to.Name == "Struct"
		}
		if from.Module != "" && to.Module != "" && from.Module != to.Module {
			return false
		}
		if len(from.Args) > 0 && len(to.Args) > 0 && len(from.Args) == len(to.Args) {
			for i := range from.Args {
				if !c.assignable(from.Args[i], to.Args[i]) {
					return false
				}
			}
		}
		return true
	}
	if from.Kind == "enum" && to.Kind == "enum" {
		if from.Name != to.Name {
			return false
		}
		if from.Module != "" && to.Module != "" && from.Module != to.Module {
			return false
		}
		if len(from.Args) > 0 && len(to.Args) > 0 && len(from.Args) == len(to.Args) {
			for i := range from.Args {
				if !c.assignable(from.Args[i], to.Args[i]) {
					return false
				}
			}
		}
		return true
	}
	if from.Kind == "func" && to.Kind == "func" {
		if from.Return == nil && to.Return == nil {
			return true
		}
		if len(from.Params) != len(to.Params) {
			return false
		}
		for i := range from.Params {
			if !c.assignable(to.Params[i], from.Params[i]) && !c.assignable(from.Params[i], to.Params[i]) {
				return false
			}
		}
		if from.Return != nil && to.Return != nil {
			return c.assignable(*from.Return, *to.Return)
		}
		return true
	}
	return from.Kind == to.Kind
}

func (c *checker) funcDeclType(fn *ast.FuncDecl) Type {
	if fn == nil {
		return TypeAny
	}
	params := make([]Type, len(fn.Params))
	subst := make(map[string]Type, len(fn.TypeParams))
	for _, tp := range fn.TypeParams {
		subst[tp] = TypeAny
	}
	fnMod := c.prog.FuncModule[fn]
	for i, p := range fn.Params {
		params[i] = c.resolveTypeRefInMod(fnMod, p.Type, p.Span, subst)
	}
	ret := c.resolveTypeRefInMod(fnMod, fn.ReturnType, fn.Span, subst)
	return FuncOf(params, ret)
}

func (c *checker) checkFuncDeclVisibility(fn *ast.FuncDecl, span lexer.Span) {
	if fn == nil || c.currentFile == nil {
		return
	}
	curMod := moduleNameOfFile(c.currentFile)
	if curMod == "" {
		return
	}
	fnMod := c.prog.FuncModule[fn]
	if fnMod == "" || fnMod == curMod || fn.Pub {
		return
	}
	c.errf(span, "func %q in module %q is private; mark it pub to use from module %q", fn.Name, fnMod, curMod)
}

func (c *checker) resolveFuncTarget(name string) (*ast.FuncDecl, bool, string) {
	if lastDot := strings.LastIndexByte(name, '.'); lastDot > 0 {
		modAlias, fnName := name[:lastDot], name[lastDot+1:]
		if modPath, aliasOK := c.resolveModuleAlias(modAlias); aliasOK {
			if qfn, qok := c.prog.QualifiedFunctions[modPath+"."+fnName]; qok {
				return qfn, true, ""
			}
		}
		return nil, false, ""
	}
	if c.currentFile != nil {
		curMod := moduleNameOfFile(c.currentFile)
		if curMod != "" {
			if qfn, ok := c.prog.QualifiedFunctions[curMod+"."+name]; ok {
				return qfn, true, ""
			}
		}
	}
	if !c.prog.FunctionAmb[name] {
		if target, ok := c.prog.Functions[name]; ok {
			return target, true, ""
		}
		return nil, false, ""
	}
	if c.currentFile == nil {
		return nil, false, fmt.Sprintf("ambiguous function %q across modules; qualify with module alias", name)
	}
	var pubMatches []*ast.FuncDecl
	var privMatch *ast.FuncDecl
	for _, imp := range c.currentFile.Imports {
		if qfn, ok := c.prog.QualifiedFunctions[imp.Path+"."+name]; ok {
			if qfn.Pub {
				pubMatches = append(pubMatches, qfn)
			} else if privMatch == nil {
				privMatch = qfn
			}
		}
	}
	if len(pubMatches) == 1 {
		return pubMatches[0], true, ""
	}
	if len(pubMatches) > 1 {
		return nil, false, fmt.Sprintf("ambiguous function %q across imported modules; qualify with module alias", name)
	}
	if privMatch != nil {
		return privMatch, true, ""
	}
	return nil, false, ""
}

func (c *checker) lookupAgent(name string) *ast.AgentDecl {
	if c.currentFunc != nil {
		if m, ok := c.prog.LocalAgents[c.currentFunc.Name]; ok {
			if ag, exists := m[name]; exists {
				return ag
			}
		}
	}
	return c.prog.Agents[name]
}

func (c *checker) cloneEnv() map[string]Type {
	out := make(map[string]Type, len(c.env))
	for k, v := range c.env {
		out[k] = v
	}
	return out
}

func calleeName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.IdentExpr:
		return e.Name
	case *ast.FieldExpr:
		base := calleeName(e.Target)
		if base != "" {
			return base + "." + e.Field
		}
		return e.Field
	default:
		return ""
	}
}

func rootIdentName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.IdentExpr:
		return e.Name
	case *ast.FieldExpr:
		return rootIdentName(e.Target)
	default:
		return ""
	}
}

func isNumericKind(kind string) bool {
	return kind == "int" || kind == "float"
}

func hasMoreSpecificType(candidate, current Type) bool {
	if current.Kind == "any" && candidate.Kind != "any" {
		return true
	}
	if candidate.Kind == "list" && current.Kind == "list" && candidate.Elem != nil && current.Elem != nil {
		return hasMoreSpecificType(*candidate.Elem, *current.Elem)
	}
	if candidate.Kind == "map" && current.Kind == "map" {
		if candidate.Key != nil && current.Key != nil && hasMoreSpecificType(*candidate.Key, *current.Key) {
			return true
		}
		if candidate.Elem != nil && current.Elem != nil && hasMoreSpecificType(*candidate.Elem, *current.Elem) {
			return true
		}
	}
	if len(candidate.Args) > 0 && len(candidate.Args) == len(current.Args) {
		for i := range candidate.Args {
			if hasMoreSpecificType(candidate.Args[i], current.Args[i]) {
				return true
			}
		}
	}
	return false
}

func (c *checker) unifyTypesStrict(a, b Type) (Type, bool) {
	aTainted, bTainted := a.Tainted, b.Tainted
	ab, bb := a.UnwrapTaint(), b.UnwrapTaint()
	var unified Type
	switch {
	case ab.Kind == "any" && bb.Kind != "any":
		unified = bb
	case bb.Kind == "any" && ab.Kind != "any":
		unified = ab
	case c.assignable(ab, bb):
		unified = bb
		if ab.Kind != "any" && c.assignable(bb, ab) && hasMoreSpecificType(ab, bb) {
			unified = ab
		}
	case c.assignable(bb, ab):
		unified = ab
	default:
		return TypeAny, false
	}
	if aTainted || bTainted {
		unified = TaintedOf(unified)
	}
	return unified, true
}
