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
	Kind    string // int | float | str | bool | duration | cost | void | any | list | map | struct | enum | func | tainted
	Name    string
	Key     *Type
	Elem    *Type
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
	if t.Name != "" {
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
	Workspace    *project.Workspace
	Files        []*ast.ModuleFile
	Modules      map[string]bool
	Types        map[string]*ast.TypeDecl
	Enums        map[string]*ast.EnumDecl
	Caps         map[string]*ast.CapDecl
	Roles        map[string]*ast.RoleDecl
	Budgets      map[string]*ast.BudgetDecl
	Agents       map[string]*ast.AgentDecl
	LocalAgents  map[string]map[string]*ast.AgentDecl
	Functions    map[string]*ast.FuncDecl
	Tests        []*ast.TestDecl
	Rules        []ast.PolicyRule
	SymbolOrigin map[string]symbolMeta
	SystemName   string
	SystemMode   string
	SystemAudit  string
	ExprTypes    map[ast.Expr]Type
	CallCaps     map[ast.Expr]*ast.CapDecl
	Diagnostics  []Diagnostic
}

type symbolMeta struct {
	Module string
	Pub    bool
	System bool
}

type checker struct {
	prog        *Program
	currentFile *ast.ModuleFile
	currentFunc *ast.FuncDecl
	inLambda    bool
	grantedCaps map[string]*ast.CapDecl
	approved    map[string]bool
	env         map[string]Type
}

// Check runs static semantic analysis across all parsed module files in a workspace.
func Check(ws *project.Workspace, files []*ast.ModuleFile) (*Program, error) {
	prog := &Program{
		Workspace:    ws,
		Files:        files,
		Modules:      make(map[string]bool),
		Types:        make(map[string]*ast.TypeDecl),
		Enums:        make(map[string]*ast.EnumDecl),
		Caps:         make(map[string]*ast.CapDecl),
		Roles:        make(map[string]*ast.RoleDecl),
		Budgets:      make(map[string]*ast.BudgetDecl),
		Agents:       make(map[string]*ast.AgentDecl),
		LocalAgents:  make(map[string]map[string]*ast.AgentDecl),
		Functions:    make(map[string]*ast.FuncDecl),
		SymbolOrigin: make(map[string]symbolMeta),
		SystemMode:   "enforce",
		SystemAudit:  "write_ahead",
		ExprTypes:    make(map[ast.Expr]Type),
		CallCaps:     make(map[ast.Expr]*ast.CapDecl),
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
				if _, exists := c.prog.Types[d.Name]; exists {
					c.errf(d.Span, "duplicate type %q", d.Name)
				} else {
					c.prog.Types[d.Name] = d
					c.prog.SymbolOrigin["type:"+d.Name] = symbolMeta{Module: modName, Pub: d.Pub, System: isSys}
				}
			case *ast.EnumDecl:
				if _, exists := c.prog.Enums[d.Name]; exists {
					c.errf(d.Span, "duplicate enum %q", d.Name)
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
				if prev, exists := c.prog.Functions[d.Name]; exists {
					if !prev.HasBody && d.HasBody {
						c.prog.Functions[d.Name] = d
						c.prog.SymbolOrigin["func:"+d.Name] = symbolMeta{Module: modName, Pub: d.Pub, System: isSys}
					} else if prev.HasBody && !d.HasBody {
						// Signature declaration matches existing body.
					} else {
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
}

func (c *checker) validateImports(files []*ast.ModuleFile) {
	for _, mf := range files {
		for _, imp := range mf.Imports {
			if !c.prog.Modules[imp.Path] {
				c.errf(imp.Span, "unknown imported module %q", imp.Path)
			}
		}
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
	seen := make(map[string]bool)
	for _, mf := range c.prog.Files {
		c.currentFile = mf
		for _, decl := range mf.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if !fn.HasBody && c.prog.Functions[fn.Name] != fn {
				continue
			}
			if seen[fn.Name] {
				continue
			}
			seen[fn.Name] = true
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

	lastType := TypeVoid
	for i, stmt := range fn.Body {
		st := c.checkStmt(stmt)
		if i == len(fn.Body)-1 {
			lastType = st
		}
		if _, isRet := stmt.(*ast.ReturnStmt); isRet {
			lastType = st
		}
	}

	if retType.Kind != "void" && !c.assignable(lastType, retType) {
		c.errf(fn.Span, "function %q returns %s, expected %s", fn.Name, lastType.String(), retType.String())
	}
}

func (c *checker) checkStmt(stmt ast.Stmt) Type {
	switch s := stmt.(type) {
	case *ast.LetStmt:
		c.checkModifiers(s.Mod, s.Span)
		valType := c.checkExpr(s.Value)
		if s.Type != nil {
			wantType := c.resolveTypeRef(*s.Type, s.Span)
			if !c.assignable(valType, wantType) {
				c.errf(s.Span, "let %s annotated as %s, got %s", s.Name, wantType.String(), valType.String())
			}
			c.env[s.Name] = wantType
			return wantType
		}
		c.env[s.Name] = valType
		return valType
	case *ast.AssignStmt:
		prevType, exists := c.env[s.Name]
		if !exists {
			c.errf(s.Span, "cannot assign to undefined variable %q", s.Name)
			return c.checkExpr(s.Value)
		}
		valType := c.checkExpr(s.Value)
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
		if s.IndexName != "" {
			c.env[s.IndexName] = TypeInt
		}
		c.env[s.VarName] = elemType
		for _, bodyStmt := range s.Body {
			c.checkStmt(bodyStmt)
		}
		c.env = saved
		return TypeVoid
	case *ast.ReturnStmt:
		if s.Value == nil {
			return TypeVoid
		}
		return c.checkExpr(s.Value)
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
		return c.checkExpr(s.Expr)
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
	if expr == nil {
		return TypeVoid
	}
	t := c.inferExpr(expr)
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
		if _, ok := c.prog.Functions[e.Name]; ok {
			return Type{Kind: "func", Name: e.Name}
		}
		switch e.Name {
		case "io", "net", "fs", "memory", "agent", "shell":
			return Type{Kind: "namespace", Name: e.Name}
		case "user", "project", "run":
			return TypeStr
		}
		if _, ok := c.prog.Enums[e.Name]; ok {
			return Type{Kind: "enum_type", Name: e.Name}
		}
		c.errf(e.Span, "undefined identifier %q", e.Name)
		return TypeAny

	case *ast.ListExpr:
		if len(e.Items) == 0 {
			return ListOf(TypeAny)
		}
		first := c.checkExpr(e.Items[0])
		anyTainted := first.Tainted
		for _, item := range e.Items[1:] {
			it := c.checkExpr(item)
			if it.Tainted {
				anyTainted = true
			}
		}
		res := ListOf(first.UnwrapTaint())
		if anyTainted {
			return TaintedOf(res)
		}
		return res

	case *ast.MapExpr:
		if len(e.Entries) == 0 {
			return MapOf(TypeStr, TypeAny)
		}
		kt := c.checkExpr(e.Entries[0].Key)
		vt := c.checkExpr(e.Entries[0].Value)
		anyTainted := kt.Tainted || vt.Tainted
		for _, ent := range e.Entries[1:] {
			ekt := c.checkExpr(ent.Key)
			evt := c.checkExpr(ent.Value)
			if ekt.Tainted || evt.Tainted {
				anyTainted = true
			}
		}
		res := MapOf(kt.UnwrapTaint(), vt.UnwrapTaint())
		if anyTainted {
			return TaintedOf(res)
		}
		return res

	case *ast.LambdaExpr:
		savedEnv := c.cloneEnv()
		savedInLam := c.inLambda
		c.inLambda = true
		pTypes := make([]Type, len(e.Params))
		for i, param := range e.Params {
			pt := TypeAny
			if param.Type.Name != "" {
				pt = c.resolveTypeRef(param.Type, param.Span)
			}
			pTypes[i] = pt
			c.env[param.Name] = pt
		}
		retT := TypeVoid
		for i, st := range e.Body {
			t := c.checkStmt(st)
			if i == len(e.Body)-1 {
				retT = t
			}
			if _, isRet := st.(*ast.ReturnStmt); isRet {
				retT = t
			}
		}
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
		td, ok := c.prog.Types[e.TypeName]
		if !ok {
			c.errf(e.Span, "unknown struct type %q", e.TypeName)
			for _, f := range e.Fields {
				c.checkExpr(f.Value)
			}
			return TypeAny
		}
		expected := c.resolveTypeRef(td.Alias, td.Span)
		seen := make(map[string]bool)
		anyTainted := false
		for _, f := range e.Fields {
			ft := c.checkExpr(f.Value)
			if ft.Tainted {
				anyTainted = true
			}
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

	case *ast.UnaryExpr:
		inner := c.checkExpr(e.Expr)
		switch e.Op {
		case "!":
			if inner.UnwrapTaint().Kind != "bool" && inner.Kind != "any" {
				c.errf(e.Span, "operator ! requires Bool, got %s", inner.String())
			}
			return TypeBool
		case "-":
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
				return t
			}
			_ = left
			return c.checkExpr(e.Right)
		}
		lt := c.checkExpr(e.Left)
		rt := c.checkExpr(e.Right)
		tainted := lt.Tainted || rt.Tainted
		var res Type
		switch e.Op {
		case "==", "!=", "<", "<=", ">", ">=", "&&", "||":
			res = TypeBool
		case "+":
			if lt.UnwrapTaint().Kind == "str" || rt.UnwrapTaint().Kind == "str" {
				res = TypeStr
			} else if lt.UnwrapTaint().Kind == "float" || rt.UnwrapTaint().Kind == "float" {
				res = TypeFloat
			} else {
				res = lt.UnwrapTaint()
			}
		case "-", "*", "/", "%":
			if lt.UnwrapTaint().Kind == "float" || rt.UnwrapTaint().Kind == "float" {
				res = TypeFloat
			} else {
				res = TypeInt
			}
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
		if targetT.Kind == "enum_type" {
			if ed, ok := c.prog.Enums[targetT.Name]; ok {
				c.checkVisibility("enum", ed.Name, e.Span)
				for _, v := range ed.Variants {
					if v.Name == e.Field {
						return Type{Kind: "enum", Name: ed.Name}
					}
				}
				c.errf(e.Span, "enum %q has no variant %q", ed.Name, e.Field)
				return Type{Kind: "enum", Name: ed.Name}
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

	case *ast.IfExpr:
		condT := c.checkExpr(e.Cond)
		if condT.UnwrapTaint().Kind != "bool" && condT.Kind != "any" {
			c.errf(e.Cond.GetSpan(), "if condition must be Bool, got %s", condT.String())
		}
		savedEnv := c.cloneEnv()
		thenT := TypeVoid
		for i, st := range e.Then {
			t := c.checkStmt(st)
			if i == len(e.Then)-1 {
				thenT = t
			}
		}
		c.env = savedEnv
		elseT := thenT
		if len(e.Else) > 0 {
			for i, st := range e.Else {
				t := c.checkStmt(st)
				if i == len(e.Else)-1 {
					elseT = t
				}
			}
			c.env = savedEnv
		}
		if thenT.Tainted || elseT.Tainted {
			return TaintedOf(thenT.UnwrapTaint())
		}
		return thenT

	case *ast.MatchExpr:
		subjT := c.checkExpr(e.Subject)
		subjUnwrapped := subjT.UnwrapTaint()
		var enumDecl *ast.EnumDecl
		if subjUnwrapped.Kind == "enum" {
			enumDecl = c.prog.Enums[subjUnwrapped.Name]
		}
		coveredVariants := make(map[string]bool)
		hasWildcard := false

		res := TypeVoid
		for i, arm := range e.Arms {
			saved := c.cloneEnv()
			if arm.Pattern == "_" {
				hasWildcard = true
			} else if enumDecl != nil && arm.LitKind == "" {
				if arm.EnumName != "" && arm.EnumName != enumDecl.Name {
					c.errf(arm.Span, "match pattern enum %q does not match subject enum %q", arm.EnumName, enumDecl.Name)
				}
				var matchedVariant *ast.EnumVariant
				for idx := range enumDecl.Variants {
					if enumDecl.Variants[idx].Name == arm.Pattern {
						matchedVariant = &enumDecl.Variants[idx]
						break
					}
				}
				if matchedVariant == nil {
					c.errf(arm.Span, "enum %q has no variant %q", enumDecl.Name, arm.Pattern)
				} else {
					coveredVariants[matchedVariant.Name] = true
					binds := arm.Binds
					if len(binds) == 0 && arm.Bind != "" {
						binds = []string{arm.Bind}
					}
					for bi, bname := range binds {
						bt := TypeAny
						if bi < len(matchedVariant.Fields) {
							bt = c.resolveTypeRef(matchedVariant.Fields[bi], arm.Span)
						}
						if subjT.Tainted {
							bt = TaintedOf(bt)
						}
						c.env[bname] = bt
					}
				}
			} else {
				for _, bname := range arm.Binds {
					c.env[bname] = TypeAny
				}
			}

			var at Type
			if len(arm.Stmts) > 0 {
				at = TypeVoid
				for si, st := range arm.Stmts {
					t := c.checkStmt(st)
					if si == len(arm.Stmts)-1 {
						at = t
					}
					if _, isRet := st.(*ast.ReturnStmt); isRet {
						at = t
					}
				}
			} else {
				at = c.checkExpr(arm.Body)
			}
			if i == 0 {
				res = at
			}
			c.env = saved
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
		}
		return res

	default:
		return TypeAny
	}
}

func (c *checker) checkCall(call *ast.CallExpr) Type {
	name := calleeName(call.Callee)

	// Enum variant constructor: e.g. Outcome.Ok(...)
	if dot := strings.IndexByte(name, '.'); dot > 0 {
		enumName, variant := name[:dot], name[dot+1:]
		if ed, ok := c.prog.Enums[enumName]; ok {
			c.checkVisibility("enum", ed.Name, call.Span)
			argTypes := make([]Type, len(call.Args))
			for i, arg := range call.Args {
				argTypes[i] = c.checkExpr(arg)
			}
			for _, v := range ed.Variants {
				if v.Name == variant {
					if len(argTypes) != len(v.Fields) {
						c.errf(call.Span, "variant %s.%s expects %d argument(s), got %d", enumName, variant, len(v.Fields), len(argTypes))
					} else {
						for i, ftRef := range v.Fields {
							ft := c.resolveTypeRef(ftRef, call.Span)
							if !c.assignable(argTypes[i], ft) {
								c.errf(call.Args[i].GetSpan(), "variant %s.%s argument %d expects %s, got %s", enumName, variant, i+1, ft.String(), argTypes[i].String())
							}
						}
					}
					return Type{Kind: "enum", Name: ed.Name}
				}
			}
			c.errf(call.Span, "enum %q has no variant %q", enumName, variant)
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
		if localT.Return != nil {
			return *localT.Return
		}
		return TypeAny
	}

	// Pure built-in functions and higher-order collection combinators
	switch name {
	case "len":
		if len(argTypes) != 1 {
			c.errf(call.Span, "len expects 1 argument, got %d", len(argTypes))
		}
		return TypeInt
	case "str":
		if len(argTypes) != 1 {
			c.errf(call.Span, "str expects 1 argument, got %d", len(argTypes))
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
	case "starts_with", "ends_with", "contains", "has_key":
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
	case "json_encode":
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
	switch name {
	case "io.print", "io.println":
		c.requireEffect(call, []string{"io.write", "io.print", "io"}, false)
		c.rejectTaintedArgs(call, argTypes, name)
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

	// User-declared function (`fn`, `fx`, `workflow`)
	target, ok := c.prog.Functions[name]
	if !ok {
		c.errf(call.Span, "undefined function %q", name)
		return TypeAny
	}
	c.checkVisibility("func", target.Name, call.Span)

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

	if len(call.Args) != len(target.Params) {
		c.errf(call.Span, "call to %q expects %d arguments, got %d", target.Name, len(target.Params), len(call.Args))
	} else {
		for i, param := range target.Params {
			pt := c.resolveTypeRef(param.Type, param.Span)
			if !c.assignable(argTypes[i], pt) {
				c.errf(call.Args[i].GetSpan(), "argument %q of %q expects %s, got %s", param.Name, target.Name, pt.String(), argTypes[i].String())
			}
		}
	}

	return c.resolveTypeRef(target.ReturnType, target.Span)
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
	switch ref.Name {
	case "", "Void":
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
			return ListOf(c.resolveTypeRef(ref.Args[0], span))
		}
		return ListOf(TypeAny)
	case "Map":
		if len(ref.Args) == 2 {
			return MapOf(c.resolveTypeRef(ref.Args[0], span), c.resolveTypeRef(ref.Args[1], span))
		}
		return MapOf(TypeStr, TypeAny)
	case "Tainted":
		if len(ref.Args) == 1 {
			return TaintedOf(c.resolveTypeRef(ref.Args[0], span))
		}
		return TaintedOf(TypeAny)
	case "Record", "Struct":
		fields := make(map[string]Type, len(ref.Fields))
		for _, f := range ref.Fields {
			fields[f.Name] = c.resolveTypeRef(f.Type, f.Span)
		}
		return Type{Kind: "struct", Name: "Record", Fields: fields}
	default:
		if td, ok := c.prog.Types[ref.Name]; ok {
			c.checkVisibility("type", td.Name, span)
			t := c.resolveTypeRef(td.Alias, td.Span)
			t.Name = td.Name
			return t
		}
		if ed, ok := c.prog.Enums[ref.Name]; ok {
			c.checkVisibility("enum", ed.Name, span)
			return Type{Kind: "enum", Name: ed.Name}
		}
		c.errf(span, "unknown type %q", ref.Name)
		return TypeAny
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
		return from.Name == to.Name || from.Name == "Record" || to.Name == "Record" || from.Name == "Struct" || to.Name == "Struct"
	}
	return from.Kind == to.Kind && (from.Name == to.Name || to.Kind != "enum")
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
