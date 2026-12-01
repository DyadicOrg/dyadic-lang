package ir

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/blackbox"
	"github.com/DyadicOrg/dyadic-lang/internal/lexer"
	"github.com/DyadicOrg/dyadic-lang/internal/types"
)

// Compile lowers a type-checked Program into a deterministic dyadic.ir/1 module.
func Compile(prog *types.Program) (*IRModule, error) {
	if prog == nil {
		return nil, fmt.Errorf("cannot compile nil program")
	}

	modName := resolveModuleName(prog)
	artifactKind, entrypoint := classifyArtifact(prog)

	mod := &IRModule{
		Schema:       SchemaVersion,
		Module:       modName,
		ArtifactKind: artifactKind,
		Entrypoint:   entrypoint,
		SystemMode:   prog.SystemMode,
		SystemAudit:  prog.SystemAudit,
		SourceSHA256: computeSourceHash(prog),
	}

	for _, r := range prog.Rules {
		mod.Rules = append(mod.Rules, IRRule{Effect: r.Effect, Target: r.Target})
	}

	capNames := sortedKeys(prog.Caps)
	for _, k := range capNames {
		c := prog.Caps[k]
		mod.Capabilities = append(mod.Capabilities, IRCap{
			Name:     c.Name,
			Effect:   c.Effect,
			Risk:     c.Risk,
			Hosts:    append([]string(nil), c.Hosts...),
			Paths:    append([]string(nil), c.Paths...),
			Commands: append([]string(nil), c.Commands...),
		})
	}

	for _, k := range sortedKeys(prog.Roles) {
		r := prog.Roles[k]
		mod.Roles = append(mod.Roles, IRRole{
			Name:     r.Name,
			Model:    r.Model,
			Fallback: append([]string(nil), r.Fallback...),
			FreeOnly: r.FreeOnly,
		})
	}

	for _, k := range sortedKeys(prog.Agents) {
		a := prog.Agents[k]
		mod.Agents = append(mod.Agents, convertAgent(a))
	}

	for _, k := range sortedKeys(prog.Budgets) {
		b := prog.Budgets[k]
		mod.Budgets = append(mod.Budgets, convertBudget(b.Spec, k))
	}

	typeMap := make(map[string]*ast.TypeDecl)
	for _, k := range sortedKeys(prog.Types) {
		td := prog.Types[k]
		if !prog.TypeAmb[td.Name] {
			typeMap[prog.CanonicalTypeName(td)] = td
		}
	}
	for _, k := range sortedKeys(prog.QualifiedTypes) {
		td := prog.QualifiedTypes[k]
		typeMap[prog.CanonicalTypeName(td)] = td
	}
	for _, cname := range sortedKeys(typeMap) {
		td := typeMap[cname]
		it := IRType{
			Name:       cname,
			TypeParams: append([]string(nil), td.TypeParams...),
		}
		if len(td.Alias.Fields) > 0 {
			for _, f := range td.Alias.Fields {
				it.Fields = append(it.Fields, IRTypeField{
					Name: f.Name,
					Type: formatTypeRef(f.Type),
				})
			}
		} else {
			it.Alias = formatTypeRef(td.Alias)
		}
		mod.Types = append(mod.Types, it)
	}

	enumMap := make(map[string]*ast.EnumDecl)
	for _, k := range sortedKeys(prog.Enums) {
		ed := prog.Enums[k]
		if !prog.EnumAmb[ed.Name] {
			enumMap[prog.CanonicalEnumName(ed)] = ed
		}
	}
	for _, k := range sortedKeys(prog.QualifiedEnums) {
		ed := prog.QualifiedEnums[k]
		enumMap[prog.CanonicalEnumName(ed)] = ed
	}
	for _, cname := range sortedKeys(enumMap) {
		ed := enumMap[cname]
		var variants []IREnumVariant
		for _, v := range ed.Variants {
			fields := make([]string, len(v.Fields))
			for i, f := range v.Fields {
				fields[i] = formatTypeRef(f)
			}
			variants = append(variants, IREnumVariant{Name: v.Name, Fields: fields})
		}
		mod.Enums = append(mod.Enums, IREnum{
			Name:       cname,
			TypeParams: append([]string(nil), ed.TypeParams...),
			Variants:   variants,
		})
	}

	seenFuncs := make(map[string]bool)
	for _, mf := range prog.Files {
		modFileName := mf.Module
		if modFileName == "" && mf.Package != nil {
			modFileName = mf.Package.Name
		}
		for _, decl := range mf.Decls {
			if td, ok := decl.(*ast.TestDecl); ok {
				body := make([]IRStmt, len(td.Body))
				for i, st := range td.Body {
					body[i] = lowerStmt(st, nil, nil, prog)
				}
				mod.Tests = append(mod.Tests, IRTest{
					Name: td.Name,
					Body: body,
					Span: td.Span,
				})
				continue
			}
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			canonName := prog.CanonicalFuncName(fn)
			qKey := fn.Name
			if modFileName != "" {
				qKey = modFileName + "." + fn.Name
			}
			canonical := prog.QualifiedFunctions[qKey]
			if canonical == nil {
				canonical = prog.Functions[fn.Name]
			}
			if canonical == nil || seenFuncs[canonName] {
				continue
			}
			if !fn.HasBody && canonical != fn {
				continue
			}
			seenFuncs[canonName] = true

			mod.Functions = append(mod.Functions, compileFunction(canonical, modFileName, canonName, prog))
			if canonical.HasBody && (canonical.Workflow || canonical.Effectful) {
				g, err := compileGraph(prog, canonical, canonName)
				if err != nil {
					return nil, err
				}
				mod.Graphs = append(mod.Graphs, g)
			}
		}
	}

	reviewPayload := map[string]any{
		"module":       mod.Module,
		"capabilities": mod.Capabilities,
		"roles":        mod.Roles,
		"agents":       mod.Agents,
		"budgets":      mod.Budgets,
		"rules":        mod.Rules,
		"graphs":       mod.Graphs,
	}
	canon, err := blackbox.Canonicalize(reviewPayload)
	if err != nil {
		return nil, fmt.Errorf("compute review sha256: %w", err)
	}
	sum := sha256.Sum256(canon)
	mod.ReviewSHA256 = hex.EncodeToString(sum[:])

	return mod, nil
}

func resolveModuleName(prog *types.Program) string {
	for _, mf := range prog.Files {
		if mf.Module != "" {
			return mf.Module
		}
		if mf.Package != nil && mf.Package.Name != "" {
			return mf.Package.Name
		}
	}
	if prog.Workspace != nil && prog.Workspace.Manifest.Package.Name != "" {
		return prog.Workspace.Manifest.Package.Name
	}
	return "main"
}

func classifyArtifact(prog *types.Program) (string, string) {
	if prog.Workspace != nil && prog.Workspace.Manifest.Package.Entrypoint != "" {
		return "program", prog.Workspace.Manifest.Package.Entrypoint
	}
	if _, hasMain := prog.Functions["main"]; hasMain {
		return "program", "main"
	}
	hasBody := false
	hasWorkflow := false
	firstRun := ""
	for _, mf := range prog.Files {
		for _, decl := range mf.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.HasBody {
				hasBody = true
				if firstRun == "" && (fn.Workflow || fn.Effectful) {
					firstRun = fn.Name
				}
				if fn.Workflow {
					hasWorkflow = true
				}
			}
		}
	}
	if !hasBody {
		return "library", ""
	}
	if hasWorkflow {
		return "workflow", firstRun
	}
	return "program", firstRun
}

func computeSourceHash(prog *types.Program) string {
	h := sha256.New()
	if prog.Workspace != nil {
		for _, sf := range prog.Workspace.Files {
			h.Write([]byte(sf.RelPath))
			h.Write([]byte{0})
			normalized := strings.ReplaceAll(string(sf.Content), "\r\n", "\n")
			h.Write([]byte(normalized))
			h.Write([]byte{0})
		}
	} else {
		for _, mf := range prog.Files {
			h.Write([]byte(mf.Path))
			h.Write([]byte{0})
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

func compileFunction(fn *ast.FuncDecl, modName, canonName string, prog *types.Program) IRFunction {
	out := IRFunction{
		Name:         canonName,
		Module:       modName,
		TypeParams:   append([]string(nil), fn.TypeParams...),
		Pub:          fn.Pub,
		Effectful:    fn.Effectful,
		Speculatable: fn.Speculatable,
		ReturnType:   formatTypeRef(fn.ReturnType),
		Caps:         append([]string(nil), fn.Caps...),
	}
	for _, p := range fn.Params {
		out.Params = append(out.Params, IRParam{
			Name: p.Name,
			Type: formatTypeRef(p.Type),
		})
	}
	for _, st := range fn.Body {
		out.Body = append(out.Body, lowerStmt(st, nil, nil, prog))
	}
	return out
}

type graphBuilder struct {
	prog         *types.Program
	fn           *ast.FuncDecl
	boundRef     map[string]FutureRef
	usedIDs      map[string]int
	lastApproval map[string]string
	lastMutateID string
	pendingReads []string
	nodes        []IRNode
	nodeByID     map[string]*IRNode
}

func compileGraph(prog *types.Program, fn *ast.FuncDecl, canonName string) (IRGraph, error) {
	b := &graphBuilder{
		prog:         prog,
		fn:           fn,
		boundRef:     make(map[string]FutureRef),
		usedIDs:      make(map[string]int),
		lastApproval: make(map[string]string),
		nodeByID:     make(map[string]*IRNode),
	}

	budget := resolveGraphBudget(prog, fn)
	g := IRGraph{
		Name:       canonName,
		Workflow:   fn.Workflow,
		ReturnType: formatTypeRef(fn.ReturnType),
		Caps:       append([]string(nil), fn.Caps...),
		Budget:     budget,
	}
	for _, p := range fn.Params {
		g.Params = append(g.Params, IRParam{
			Name: p.Name,
			Type: formatTypeRef(p.Type),
		})
	}
	for _, ag := range fn.Agents {
		g.Agents = append(g.Agents, convertAgent(&ag))
	}

	for _, st := range fn.Body {
		switch s := st.(type) {
		case *ast.LetStmt:
			id := b.allocID(s.Name)
			node := b.buildExprNode(id, s.Name, s.Value, s.Mod, s.Span)
			b.addNode(node)
			b.boundRef[s.Name] = FutureRef{Node: id}
			g.ResultNode = id

		case *ast.AssignStmt:
			id := b.allocID(s.Name)
			node := b.buildExprNode(id, s.Name, s.Value, ast.Modifiers{}, s.Span)
			b.addNode(node)
			b.boundRef[s.Name] = FutureRef{Node: id}
			g.ResultNode = id

		case *ast.IndexAssignStmt:
			depsMap := make(map[string]bool)
			lowered := lowerStmt(s, b.boundRef, depsMap, prog)
			bindName := ""
			if idExpr, ok := s.Target.(*ast.IdentExpr); ok {
				bindName = idExpr.Name
			}
			slug := "set_" + bindName
			if bindName == "" {
				slug = "set_index"
			}
			id := b.allocID(slug)
			deps := sortedKeys(depsMap)
			node := IRNode{
				ID:        id,
				Bind:      bindName,
				Op:        "pure_call",
				Symbol:    "__index_set",
				Inputs:    lowered.Args,
				DependsOn: deps,
				Span:      s.Span,
			}
			b.addNode(node)
			if bindName != "" {
				b.boundRef[bindName] = FutureRef{Node: id}
			}
			g.ResultNode = id

		case *ast.FieldAssignStmt:
			depsMap := make(map[string]bool)
			lowered := lowerStmt(s, b.boundRef, depsMap, prog)
			bindName := ""
			if idExpr, ok := s.Target.(*ast.IdentExpr); ok {
				bindName = idExpr.Name
			}
			slug := "setf_" + bindName
			if bindName == "" {
				slug = "set_field"
			}
			id := b.allocID(slug)
			deps := sortedKeys(depsMap)
			inputs := []IRExpr{}
			if len(lowered.Args) >= 2 {
				inputs = []IRExpr{
					lowered.Args[0],
					{Kind: "lit", LitKind: "string", Value: s.Field},
					lowered.Args[1],
				}
			}
			node := IRNode{
				ID:        id,
				Bind:      bindName,
				Op:        "pure_call",
				Symbol:    "__field_set",
				Inputs:    inputs,
				DependsOn: deps,
				Span:      s.Span,
			}
			b.addNode(node)
			if bindName != "" {
				b.boundRef[bindName] = FutureRef{Node: id}
			}
			g.ResultNode = id

		case *ast.ForStmt:
			node := b.buildLoopNode(s, "for_"+s.VarName, "for", s.Span, prog)
			b.addNode(node)
			b.lastMutateID = node.ID
			g.ResultNode = node.ID

		case *ast.WhileStmt:
			node := b.buildLoopNode(s, "while", "while", s.Span, prog)
			b.addNode(node)
			b.lastMutateID = node.ID
			g.ResultNode = node.ID

		case *ast.RequireApprovalStmt:
			id := b.allocID("approve_" + s.Target)
			depsMap := make(map[string]bool)
			if b.lastMutateID != "" {
				depsMap[b.lastMutateID] = true
			}
			for _, rid := range b.pendingReads {
				depsMap[rid] = true
			}
			b.pendingReads = nil
			deps := sortedKeys(depsMap)
			risk := "mutate"
			if c, ok := prog.Caps[s.Target]; ok {
				risk = c.Risk
			}
			node := IRNode{
				ID:         id,
				Op:         "approval_gate",
				Symbol:     s.Target,
				Capability: s.Target,
				Risk:       risk,
				Inputs:     []IRExpr{{Kind: "lit", LitKind: "string", Value: s.Reason}},
				DependsOn:  deps,
				Span:       s.Span,
			}
			b.addNode(node)
			b.lastApproval[s.Target] = id
			b.lastMutateID = id
			g.ResultNode = id

		case *ast.ReturnStmt:
			if s.Value == nil {
				continue
			}
			if ident, ok := s.Value.(*ast.IdentExpr); ok {
				if existing, bound := b.boundRef[ident.Name]; bound && existing.Field == "" {
					g.ResultNode = existing.Node
					continue
				}
			}
			id := b.allocID("return")
			node := b.buildExprNode(id, "", s.Value, ast.Modifiers{}, s.Span)
			if node.Op == "const" || node.Op == "pure_call" {
				node.Op = "return"
			}
			b.addNode(node)
			g.ResultNode = id

		case *ast.ExprStmt:
			id := b.allocID(slugForExpr(s.Expr))
			node := b.buildExprNode(id, "", s.Expr, s.Mod, s.Span)
			b.addNode(node)
			g.ResultNode = id
		}
	}

	if budget.Nodes > 0 && len(b.nodes) > budget.Nodes {
		return IRGraph{}, fmt.Errorf("%s: graph %q has %d nodes, exceeding budget limit %d",
			fn.Span, fn.Name, len(b.nodes), budget.Nodes)
	}
	if prog.Workspace != nil && prog.Workspace.Manifest.Build.MaxNodes > 0 && len(b.nodes) > prog.Workspace.Manifest.Build.MaxNodes {
		return IRGraph{}, fmt.Errorf("%s: graph %q has %d nodes, exceeding workspace build max_nodes %d",
			fn.Span, fn.Name, len(b.nodes), prog.Workspace.Manifest.Build.MaxNodes)
	}

	order, err := topoSortNodes(b.nodes)
	if err != nil {
		return IRGraph{}, fmt.Errorf("%s: graph %q: %w", fn.Span, fn.Name, err)
	}

	hashByID := make(map[string]string, len(b.nodes))
	for _, idx := range order {
		n := &b.nodes[idx]
		depHashes := make(map[string]string, len(n.DependsOn))
		for _, depID := range n.DependsOn {
			depHashes[depID] = hashByID[depID]
		}
		hPayload := map[string]any{
			"op":                n.Op,
			"symbol":            n.Symbol,
			"capability":        n.Capability,
			"risk":              n.Risk,
			"speculatable":      n.Speculatable,
			"tainted_output":    n.TaintedOutput,
			"inputs":            n.Inputs,
			"loop_init":         n.LoopInit,
			"loop_out":          n.LoopOut,
			"body":              n.Body,
			"when":              n.When,
			"depends_on":        n.DependsOn,
			"depends_on_hashes": depHashes,
			"retry":             n.Retry,
			"backoff_ms":        n.BackoffMS,
			"timeout_ms":        n.TimeoutMS,
			"on_failure":        n.OnFailure,
		}
		canon, err := blackbox.Canonicalize(hPayload)
		if err != nil {
			return IRGraph{}, fmt.Errorf("hash node %s: %w", n.ID, err)
		}
		sum := sha256.Sum256(canon)
		n.ContentHash = hex.EncodeToString(sum[:])
		hashByID[n.ID] = n.ContentHash
	}

	g.Nodes = b.nodes
	graphCanon, err := blackbox.Canonicalize(map[string]any{
		"name":   g.Name,
		"nodes":  g.Nodes,
		"caps":   g.Caps,
		"budget": g.Budget,
		"agents": g.Agents,
	})
	if err != nil {
		return IRGraph{}, err
	}
	gSum := sha256.Sum256(graphCanon)
	g.ReviewSHA256 = hex.EncodeToString(gSum[:])
	return g, nil
}

func (b *graphBuilder) buildExprNode(id, bind string, expr ast.Expr, mod ast.Modifiers, span lexer.Span) IRNode {
	depsMap := make(map[string]bool)
	lowered := lowerExpr(expr, b.boundRef, depsMap, b.prog)

	var whenExpr *IRExpr
	if mod.When != nil {
		w := lowerExpr(mod.When, b.boundRef, depsMap, b.prog)
		whenExpr = &w
	}

	op, symbol, capName, risk, speculatable, inputs := b.classifyNode(expr, lowered)

	if capName != "" {
		if approvalID, ok := b.lastApproval[capName]; ok {
			depsMap[approvalID] = true
		}
	}
	if b.lastMutateID != "" && (risk == "mutate" || risk == "danger" || op == "effect_call" || op == "speculate_read" || op == "agent_run") {
		depsMap[b.lastMutateID] = true
	}
	if risk == "mutate" || risk == "danger" {
		for _, rid := range b.pendingReads {
			depsMap[rid] = true
		}
		b.pendingReads = nil
	} else if op == "speculate_read" || op == "effect_call" {
		b.pendingReads = append(b.pendingReads, id)
	}

	tainted := false
	if t, ok := b.prog.ExprTypes[expr]; ok && t.Tainted {
		tainted = true
	}

	deps := make([]string, 0, len(depsMap))
	for d := range depsMap {
		deps = append(deps, d)
	}
	sort.Strings(deps)

	node := IRNode{
		ID:            id,
		Bind:          bind,
		Op:            op,
		Symbol:        symbol,
		Capability:    capName,
		Risk:          risk,
		Speculatable:  speculatable,
		TaintedOutput: tainted,
		Inputs:        inputs,
		When:          whenExpr,
		DependsOn:     deps,
		Retry:         mod.Retry,
		BackoffMS:     mod.BackoffMS,
		TimeoutMS:     mod.TimeoutMS,
		OnFailure:     mod.OnFailure,
		Span:          span,
	}

	if risk == "mutate" || risk == "danger" {
		b.lastMutateID = id
	}
	return node
}

func (b *graphBuilder) classifyNode(expr ast.Expr, lowered IRExpr) (op, symbol, capName, risk string, speculatable bool, inputs []IRExpr) {
	if bin, ok := expr.(*ast.BinaryExpr); ok && bin.Op == "|>" {
		if call, ok := bin.Right.(*ast.CallExpr); ok {
			expr = call
		}
	}

	switch e := expr.(type) {
	case *ast.VerifyExpr:
		return "verify_taint", "verify", "", "safe", false, []IRExpr{lowered}
	case *ast.IfExpr:
		return "branch", "if", "", "", false, []IRExpr{lowered}
	case *ast.CallExpr:
		name := resolvedCallName(b.prog, e)
		isDynamic := b.prog != nil && b.prog.DynamicCalls != nil && b.prog.DynamicCalls[e]
		capDecl := b.prog.CallCaps[e]
		if capDecl != nil {
			capName = capDecl.Name
			risk = capDecl.Risk
		}
		if isDynamic || (name == "" && lowered.Cond != nil) {
			return "pure_call", "eval", capName, risk, false, []IRExpr{lowered}
		}
		if name == "agent.run" {
			agName := ""
			if len(e.Args) > 0 {
				if id, ok := e.Args[0].(*ast.IdentExpr); ok {
					agName = id.Name
				}
			}
			if risk == "" {
				risk = "safe"
			}
			return "agent_run", agName, capName, risk, false, lowered.Args
		}
		if name == "console_print" || name == "io.print" || name == "io.println" {
			if risk == "" {
				risk = "safe"
			}
			return "effect_call", name, capName, risk, false, lowered.Args
		}
		if capDecl != nil {
			if capDecl.Risk == "read" {
				return "speculate_read", name, capName, risk, true, lowered.Args
			}
			return "effect_call", name, capName, risk, false, lowered.Args
		}
		if target := lookupIRFuncDecl(b.prog, name); target != nil && (target.Effectful || target.Workflow) {
			if target.Speculatable {
				return "speculate_read", name, capName, "read", true, lowered.Args
			}
			return "effect_call", name, capName, risk, false, lowered.Args
		}
		return "pure_call", name, "", "", false, lowered.Args
	case *ast.LiteralExpr:
		return "const", "", "", "", false, []IRExpr{lowered}
	default:
		return "pure_call", "eval", "", "", false, []IRExpr{lowered}
	}
}

func (b *graphBuilder) allocID(base string) string {
	slug := sanitizeSlug(base)
	b.usedIDs[slug]++
	if b.usedIDs[slug] == 1 {
		return slug
	}
	return fmt.Sprintf("%s_%d", slug, b.usedIDs[slug])
}

func (b *graphBuilder) addNode(n IRNode) {
	b.nodes = append(b.nodes, n)
	b.nodeByID[n.ID] = &b.nodes[len(b.nodes)-1]
}

func (b *graphBuilder) buildLoopNode(loopAst ast.Stmt, slug, symbol string, span lexer.Span, prog *types.Program) IRNode {
	reads := make(map[string]bool)
	writes := make(map[string]bool)
	collectLoopVarsStmt(loopAst, reads, writes)

	depsMap := make(map[string]bool)
	if b.lastMutateID != "" {
		depsMap[b.lastMutateID] = true
	}
	for _, rid := range b.pendingReads {
		depsMap[rid] = true
	}
	b.pendingReads = nil

	loopInit := make(map[string]IRExpr)
	allVars := make(map[string]bool)
	for v := range reads {
		allVars[v] = true
	}
	for v := range writes {
		allVars[v] = true
	}
	for _, v := range sortedKeys(allVars) {
		if ref, ok := b.boundRef[v]; ok {
			depsMap[ref.Node] = true
			r := ref
			loopInit[v] = IRExpr{Kind: "future", Future: &r}
		}
	}

	var loopOut []string
	for _, v := range sortedKeys(writes) {
		if _, ok := b.boundRef[v]; ok {
			loopOut = append(loopOut, v)
		}
	}

	loweredLoop := lowerStmt(loopAst, nil, nil, prog)
	id := b.allocID(slug)
	for _, v := range loopOut {
		b.boundRef[v] = FutureRef{Node: id, Field: v}
	}
	if len(loopInit) == 0 {
		loopInit = nil
	}

	return IRNode{
		ID:        id,
		Op:        "loop",
		Symbol:    symbol,
		LoopInit:  loopInit,
		LoopOut:   loopOut,
		Body:      []IRStmt{loweredLoop},
		DependsOn: sortedKeys(depsMap),
		Span:      span,
	}
}

func collectLoopVarsStmt(st ast.Stmt, reads, writes map[string]bool) {
	if st == nil {
		return
	}
	switch s := st.(type) {
	case *ast.LetStmt:
		collectLoopVarsExpr(s.Value, reads)
		collectLoopVarsExpr(s.Mod.When, reads)
	case *ast.AssignStmt:
		writes[s.Name] = true
		collectLoopVarsExpr(s.Value, reads)
	case *ast.IndexAssignStmt:
		if id, ok := s.Target.(*ast.IdentExpr); ok {
			reads[id.Name] = true
			writes[id.Name] = true
		} else {
			collectLoopVarsExpr(s.Target, reads)
		}
		collectLoopVarsExpr(s.Index, reads)
		collectLoopVarsExpr(s.Value, reads)
	case *ast.FieldAssignStmt:
		if id, ok := s.Target.(*ast.IdentExpr); ok {
			reads[id.Name] = true
			writes[id.Name] = true
		} else {
			collectLoopVarsExpr(s.Target, reads)
		}
		collectLoopVarsExpr(s.Value, reads)
	case *ast.ForStmt:
		collectLoopVarsExpr(s.Iterable, reads)
		for _, bst := range s.Body {
			collectLoopVarsStmt(bst, reads, writes)
		}
	case *ast.WhileStmt:
		collectLoopVarsExpr(s.Cond, reads)
		for _, bst := range s.Body {
			collectLoopVarsStmt(bst, reads, writes)
		}
	case *ast.ReturnStmt:
		collectLoopVarsExpr(s.Value, reads)
	case *ast.ExprStmt:
		collectLoopVarsExpr(s.Expr, reads)
		collectLoopVarsExpr(s.Mod.When, reads)
	}
}

func collectLoopVarsExpr(expr ast.Expr, reads map[string]bool) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *ast.IdentExpr:
		reads[e.Name] = true
	case *ast.ListExpr:
		for _, it := range e.Items {
			collectLoopVarsExpr(it, reads)
		}
	case *ast.MapExpr:
		for _, ent := range e.Entries {
			collectLoopVarsExpr(ent.Key, reads)
			collectLoopVarsExpr(ent.Value, reads)
		}
	case *ast.LambdaExpr:
		for _, st := range e.Body {
			collectLoopVarsStmt(st, reads, make(map[string]bool))
		}
	case *ast.StructExpr:
		for _, f := range e.Fields {
			collectLoopVarsExpr(f.Value, reads)
		}
	case *ast.UnaryExpr:
		collectLoopVarsExpr(e.Expr, reads)
	case *ast.BinaryExpr:
		collectLoopVarsExpr(e.Left, reads)
		collectLoopVarsExpr(e.Right, reads)
	case *ast.FieldExpr:
		collectLoopVarsExpr(e.Target, reads)
	case *ast.IndexExpr:
		collectLoopVarsExpr(e.Target, reads)
		collectLoopVarsExpr(e.Index, reads)
	case *ast.CallExpr:
		collectLoopVarsExpr(e.Callee, reads)
		for _, a := range e.Args {
			collectLoopVarsExpr(a, reads)
		}
	case *ast.VerifyExpr:
		collectLoopVarsExpr(e.Target, reads)
	case *ast.TryExpr:
		collectLoopVarsExpr(e.Target, reads)
	case *ast.IfExpr:
		collectLoopVarsExpr(e.Cond, reads)
		for _, st := range e.Then {
			collectLoopVarsStmt(st, reads, make(map[string]bool))
		}
		for _, st := range e.Else {
			collectLoopVarsStmt(st, reads, make(map[string]bool))
		}
	case *ast.MatchExpr:
		collectLoopVarsExpr(e.Subject, reads)
		for _, arm := range e.Arms {
			collectLoopVarsExpr(arm.Guard, reads)
			for _, st := range arm.Stmts {
				collectLoopVarsStmt(st, reads, make(map[string]bool))
			}
			collectLoopVarsExpr(arm.Body, reads)
		}
	case *ast.InterpStringExpr:
		for _, part := range e.Parts {
			collectLoopVarsExpr(part, reads)
		}
	}
}

func lookupIRFuncDecl(prog *types.Program, canonName string) *ast.FuncDecl {
	if prog == nil {
		return nil
	}
	if fn, ok := prog.Functions[canonName]; ok && !prog.FunctionAmb[canonName] {
		return fn
	}
	for fn, name := range prog.CanonicalFuncs {
		if name == canonName {
			return fn
		}
	}
	return nil
}

func lowerStmt(st ast.Stmt, bound map[string]FutureRef, deps map[string]bool, prog *types.Program) IRStmt {
	switch s := st.(type) {
	case *ast.LetStmt:
		e := lowerExpr(s.Value, bound, deps, prog)
		return IRStmt{Kind: "let", Name: s.Name, Expr: &e, Mod: lowerMod(s.Mod, bound, deps, prog)}
	case *ast.AssignStmt:
		e := lowerExpr(s.Value, bound, deps, prog)
		return IRStmt{Kind: "assign", Name: s.Name, Expr: &e}
	case *ast.IndexAssignStmt:
		rootName := ""
		if id, ok := s.Target.(*ast.IdentExpr); ok {
			rootName = id.Name
		}
		return IRStmt{
			Kind: "index_assign",
			Name: rootName,
			Args: []IRExpr{
				lowerExpr(s.Target, bound, deps, prog),
				lowerExpr(s.Index, bound, deps, prog),
				lowerExpr(s.Value, bound, deps, prog),
			},
		}
	case *ast.FieldAssignStmt:
		rootName := ""
		if id, ok := s.Target.(*ast.IdentExpr); ok {
			rootName = id.Name
		}
		return IRStmt{
			Kind:      "field_assign",
			Name:      rootName,
			IndexName: s.Field,
			Args: []IRExpr{
				lowerExpr(s.Target, bound, deps, prog),
				lowerExpr(s.Value, bound, deps, prog),
			},
		}
	case *ast.ForStmt:
		iter := lowerExpr(s.Iterable, bound, deps, prog)
		body := make([]IRStmt, len(s.Body))
		for i, bst := range s.Body {
			body[i] = lowerStmt(bst, bound, deps, prog)
		}
		return IRStmt{Kind: "for", IndexName: s.IndexName, Name: s.VarName, Expr: &iter, Body: body}
	case *ast.WhileStmt:
		cond := lowerExpr(s.Cond, bound, deps, prog)
		body := make([]IRStmt, len(s.Body))
		for i, bst := range s.Body {
			body[i] = lowerStmt(bst, bound, deps, prog)
		}
		return IRStmt{Kind: "while", Expr: &cond, Body: body}
	case *ast.BreakStmt:
		return IRStmt{Kind: "break"}
	case *ast.ContinueStmt:
		return IRStmt{Kind: "continue"}
	case *ast.ReturnStmt:
		var ep *IRExpr
		if s.Value != nil {
			e := lowerExpr(s.Value, bound, deps, prog)
			ep = &e
		}
		return IRStmt{Kind: "return", Expr: ep}
	case *ast.RequireApprovalStmt:
		return IRStmt{Kind: "require_approval", Reason: s.Reason, Target: s.Target}
	case *ast.ExprStmt:
		e := lowerExpr(s.Expr, bound, deps, prog)
		return IRStmt{Kind: "expr", Expr: &e, Mod: lowerMod(s.Mod, bound, deps, prog)}
	default:
		return IRStmt{Kind: "expr"}
	}
}

func lowerMod(m ast.Modifiers, bound map[string]FutureRef, deps map[string]bool, prog *types.Program) *IRMod {
	if m.When == nil && m.Retry == 0 && m.BackoffMS == 0 && m.TimeoutMS == 0 && m.OnFailure == "" {
		return nil
	}
	var w *IRExpr
	if m.When != nil {
		e := lowerExpr(m.When, bound, deps, prog)
		w = &e
	}
	return &IRMod{
		When:      w,
		Retry:     m.Retry,
		BackoffMS: m.BackoffMS,
		TimeoutMS: m.TimeoutMS,
		OnFailure: m.OnFailure,
	}
}

func lowerExpr(expr ast.Expr, bound map[string]FutureRef, deps map[string]bool, prog *types.Program) IRExpr {
	if expr == nil {
		return IRExpr{Kind: "lit", LitKind: "bool", Value: true}
	}
	switch e := expr.(type) {
	case *ast.LiteralExpr:
		return IRExpr{Kind: "lit", LitKind: e.Kind, Value: e.Value}
	case *ast.InterpStringExpr:
		if len(e.Parts) == 0 {
			return IRExpr{Kind: "lit", LitKind: "string", Value: ""}
		}
		partAsStr := func(part ast.Expr) IRExpr {
			le := lowerExpr(part, bound, deps, prog)
			if le.Kind == "lit" && le.LitKind == "string" {
				return le
			}
			if prog != nil && prog.ExprTypes != nil {
				if pt, ok := prog.ExprTypes[part]; ok && pt.UnwrapTaint().Kind == "str" {
					return le
				}
			}
			return IRExpr{Kind: "call", Name: "str", Args: []IRExpr{le}}
		}
		acc := partAsStr(e.Parts[0])
		for _, part := range e.Parts[1:] {
			acc = IRExpr{
				Kind: "binary",
				Name: "+",
				Args: []IRExpr{acc, partAsStr(part)},
			}
		}
		return acc
	case *ast.IdentExpr:
		if bound != nil {
			if ref, ok := bound[e.Name]; ok {
				if deps != nil {
					deps[ref.Node] = true
				}
				r := ref
				return IRExpr{Kind: "future", Future: &r}
			}
		}
		if prog != nil && prog.ResolvedCalls != nil {
			if resolved, ok := prog.ResolvedCalls[e]; ok && resolved != "" {
				return IRExpr{Kind: "var", Name: resolved}
			}
		}
		return IRExpr{Kind: "var", Name: e.Name}
	case *ast.ListExpr:
		items := make([]IRExpr, len(e.Items))
		for i, it := range e.Items {
			items[i] = lowerExpr(it, bound, deps, prog)
		}
		return IRExpr{Kind: "list", Args: items}
	case *ast.MapExpr:
		entries := make([]IRMapEntry, len(e.Entries))
		for i, ent := range e.Entries {
			entries[i] = IRMapEntry{
				Key:   lowerExpr(ent.Key, bound, deps, prog),
				Value: lowerExpr(ent.Value, bound, deps, prog),
			}
		}
		return IRExpr{Kind: "map", Entries: entries}
	case *ast.LambdaExpr:
		params := make([]IRParam, len(e.Params))
		for i, p := range e.Params {
			params[i] = IRParam{Name: p.Name, Type: formatTypeRef(p.Type)}
		}
		body := make([]IRStmt, len(e.Body))
		for i, st := range e.Body {
			body[i] = lowerStmt(st, bound, deps, prog)
		}
		return IRExpr{Kind: "lambda", Params: params, Then: body}
	case *ast.StructExpr:
		fields := make([]IRFieldInit, len(e.Fields))
		for i, f := range e.Fields {
			fields[i] = IRFieldInit{Name: f.Name, Value: lowerExpr(f.Value, bound, deps, prog)}
		}
		typeName := e.TypeName
		if prog != nil && prog.ResolvedTypes != nil {
			if resolved, ok := prog.ResolvedTypes[e]; ok && resolved != "" {
				typeName = resolved
			}
		}
		return IRExpr{Kind: "struct", Name: typeName, Fields: fields}
	case *ast.UnaryExpr:
		return IRExpr{Kind: "unary", Name: e.Op, Args: []IRExpr{lowerExpr(e.Expr, bound, deps, prog)}}
	case *ast.BinaryExpr:
		if e.Op == "|>" {
			if call, ok := e.Right.(*ast.CallExpr); ok {
				args := make([]IRExpr, 0, 1+len(call.Args))
				args = append(args, lowerExpr(e.Left, bound, deps, prog))
				for _, a := range call.Args {
					args = append(args, lowerExpr(a, bound, deps, prog))
				}
				return IRExpr{Kind: "call", Name: resolvedCallName(prog, call), Args: args}
			}
		}
		if e.Op == ".." {
			return IRExpr{
				Kind: "call",
				Name: "range",
				Args: []IRExpr{lowerExpr(e.Left, bound, deps, prog), lowerExpr(e.Right, bound, deps, prog)},
			}
		}
		if e.Op == "..=" {
			hi := IRExpr{
				Kind: "binary",
				Name: "+",
				Args: []IRExpr{
					lowerExpr(e.Right, bound, deps, prog),
					{Kind: "lit", LitKind: "int", Value: int64(1)},
				},
			}
			return IRExpr{
				Kind: "call",
				Name: "range",
				Args: []IRExpr{lowerExpr(e.Left, bound, deps, prog), hi},
			}
		}
		if e.Op == "in" {
			l := lowerExpr(e.Left, bound, deps, prog)
			r := lowerExpr(e.Right, bound, deps, prog)
			callName := "contains"
			if prog != nil && prog.ExprTypes != nil {
				if rt, ok := prog.ExprTypes[e.Right]; ok && rt.UnwrapTaint().Kind == "map" {
					callName = "has_key"
				}
			}
			return IRExpr{Kind: "call", Name: callName, Args: []IRExpr{r, l}}
		}
		return IRExpr{
			Kind: "binary",
			Name: e.Op,
			Args: []IRExpr{lowerExpr(e.Left, bound, deps, prog), lowerExpr(e.Right, bound, deps, prog)},
		}
	case *ast.FieldExpr:
		if prog != nil && prog.ResolvedCalls != nil {
			if resolved, ok := prog.ResolvedCalls[e]; ok && resolved != "" {
				return IRExpr{Kind: "var", Name: resolved}
			}
		}
		if prog != nil && prog.ResolvedEnums != nil {
			if enumName, ok := prog.ResolvedEnums[e]; ok {
				return IRExpr{Kind: "enum_unit", Name: enumName + "." + e.Field}
			}
		}
		if id, ok := e.Target.(*ast.IdentExpr); ok && prog != nil && prog.Enums != nil {
			if _, isEnum := prog.Enums[id.Name]; isEnum {
				return IRExpr{Kind: "enum_unit", Name: id.Name + "." + e.Field}
			}
		}
		target := lowerExpr(e.Target, bound, deps, prog)
		if target.Kind == "future" && target.Future != nil && target.Future.Field == "" {
			f := *target.Future
			f.Field = e.Field
			return IRExpr{Kind: "future", Future: &f}
		}
		return IRExpr{Kind: "field", Name: e.Field, Args: []IRExpr{target}}
	case *ast.IndexExpr:
		return IRExpr{Kind: "index", Args: []IRExpr{lowerExpr(e.Target, bound, deps, prog), lowerExpr(e.Index, bound, deps, prog)}}
	case *ast.CallExpr:
		args := make([]IRExpr, len(e.Args))
		for i, a := range e.Args {
			args[i] = lowerExpr(a, bound, deps, prog)
		}
		name := resolvedCallName(prog, e)
		isDynamic := prog != nil && prog.DynamicCalls != nil && prog.DynamicCalls[e]
		if isDynamic || name == "" {
			var calleePtr *IRExpr
			if e.Callee != nil {
				ce := lowerExpr(e.Callee, bound, deps, prog)
				calleePtr = &ce
			}
			return IRExpr{Kind: "call", Cond: calleePtr, Args: args}
		}
		return IRExpr{Kind: "call", Name: name, Args: args}
	case *ast.VerifyExpr:
		return IRExpr{Kind: "verify", Args: []IRExpr{lowerExpr(e.Target, bound, deps, prog)}}
	case *ast.TryExpr:
		return IRExpr{Kind: "try", Args: []IRExpr{lowerExpr(e.Target, bound, deps, prog)}}
	case *ast.IfExpr:
		cond := lowerExpr(e.Cond, bound, deps, prog)
		thenStmts := make([]IRStmt, len(e.Then))
		for i, st := range e.Then {
			thenStmts[i] = lowerStmt(st, bound, deps, prog)
		}
		elseStmts := make([]IRStmt, len(e.Else))
		for i, st := range e.Else {
			elseStmts[i] = lowerStmt(st, bound, deps, prog)
		}
		return IRExpr{Kind: "if", Cond: &cond, Then: thenStmts, Else: elseStmts}
	case *ast.MatchExpr:
		subj := lowerExpr(e.Subject, bound, deps, prog)
		resolvedEnum := ""
		if prog != nil && prog.ResolvedEnums != nil {
			resolvedEnum = prog.ResolvedEnums[e]
		}
		arms := make([]IRMatchArm, len(e.Arms))
		for i, arm := range e.Arms {
			stmts := make([]IRStmt, len(arm.Stmts))
			for si, st := range arm.Stmts {
				stmts[si] = lowerStmt(st, bound, deps, prog)
			}
			var guardIR *IRExpr
			if arm.Guard != nil {
				ge := lowerExpr(arm.Guard, bound, deps, prog)
				guardIR = &ge
			}
			enumName := arm.EnumName
			if enumName != "" && resolvedEnum != "" {
				enumName = resolvedEnum
			}
			arms[i] = IRMatchArm{
				EnumName: enumName,
				Pattern:  arm.Pattern,
				LitKind:  arm.LitKind,
				Bind:     arm.Bind,
				Binds:    append([]string(nil), arm.Binds...),
				Guard:    guardIR,
				Body:     lowerExpr(arm.Body, bound, deps, prog),
				Stmts:    stmts,
			}
		}
		return IRExpr{Kind: "match", Cond: &subj, Arms: arms}
	default:
		return IRExpr{Kind: "lit", LitKind: "bool", Value: false}
	}
}

func topoSortNodes(nodes []IRNode) ([]int, error) {
	idxByID := make(map[string]int, len(nodes))
	for i, n := range nodes {
		idxByID[n.ID] = i
	}
	inDegree := make([]int, len(nodes))
	children := make([][]int, len(nodes))
	for i, n := range nodes {
		for _, depID := range n.DependsOn {
			depIdx, ok := idxByID[depID]
			if !ok {
				return nil, fmt.Errorf("node %q depends on unknown node %q", n.ID, depID)
			}
			inDegree[i]++
			children[depIdx] = append(children[depIdx], i)
		}
	}
	queue := make([]int, 0, len(nodes))
	for i, deg := range inDegree {
		if deg == 0 {
			queue = append(queue, i)
		}
	}
	order := make([]int, 0, len(nodes))
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		order = append(order, cur)
		for _, ch := range children[cur] {
			inDegree[ch]--
			if inDegree[ch] == 0 {
				queue = append(queue, ch)
			}
		}
	}
	if len(order) != len(nodes) {
		return nil, fmt.Errorf("cycle detected in operation graph")
	}
	return order, nil
}

func resolveGraphBudget(prog *types.Program, fn *ast.FuncDecl) IRBudget {
	if fn.Budget != nil {
		if fn.Budget.Ref != "" {
			if b, ok := prog.Budgets[fn.Budget.Ref]; ok {
				return convertBudget(b.Spec, fn.Budget.Ref)
			}
		}
		return convertBudget(*fn.Budget, fn.Name)
	}
	if b, ok := prog.Budgets["default"]; ok {
		return convertBudget(b.Spec, "default")
	}
	return IRBudget{Name: "default", Calls: 32, Nodes: 128, Concurrency: 4}
}

func convertAgent(a *ast.AgentDecl) IRAgent {
	return IRAgent{
		Name:         a.Name,
		Role:         strings.TrimPrefix(a.Role, "role."),
		Caps:         append([]string(nil), a.Caps...),
		Instructions: a.Instructions,
		Memory:       a.Memory,
	}
}

func convertBudget(s ast.BudgetSpec, name string) IRBudget {
	if s.Name != "" {
		name = s.Name
	}
	return IRBudget{
		Name:        name,
		Calls:       s.Calls,
		Nodes:       s.Nodes,
		Concurrency: s.Concurrency,
		CostUSD:     s.CostUSD,
		HasCost:     s.HasCost,
		WallMS:      s.WallMS,
	}
}

func formatTypeRef(ref ast.TypeRef) string {
	if ref.IsFunc {
		ps := make([]string, len(ref.Params))
		for i, p := range ref.Params {
			ps[i] = formatTypeRef(p)
		}
		ret := "Void"
		if ref.Return != nil {
			ret = formatTypeRef(*ref.Return)
		}
		return "fn(" + strings.Join(ps, ", ") + ") -> " + ret
	}
	if ref.Name == "" {
		return "Void"
	}
	if len(ref.Args) > 0 {
		parts := make([]string, len(ref.Args))
		for i, a := range ref.Args {
			parts[i] = formatTypeRef(a)
		}
		return ref.Name + "<" + strings.Join(parts, ", ") + ">"
	}
	return ref.Name
}

func resolvedCallName(prog *types.Program, call *ast.CallExpr) string {
	if prog != nil && prog.ResolvedCalls != nil {
		if rc, ok := prog.ResolvedCalls[call]; ok && rc != "" {
			return rc
		}
	}
	return callName(call.Callee)
}

func callName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.IdentExpr:
		return e.Name
	case *ast.FieldExpr:
		base := callName(e.Target)
		if base != "" {
			return base + "." + e.Field
		}
		return e.Field
	default:
		return ""
	}
}

func slugForExpr(expr ast.Expr) string {
	if call, ok := expr.(*ast.CallExpr); ok {
		if name := callName(call.Callee); name != "" {
			return name
		}
	}
	return "step"
}

func sanitizeSlug(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "step"
	}
	return b.String()
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
