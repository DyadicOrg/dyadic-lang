package ir

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/DyadicOrg/dyadic-lang/internal/blackbox"
)

// OptimizeModule performs canonical IR-to-IR constant folding, algebraic simplification,
// dead statement trimming, and unreachable pure DAG node pruning while keeping
// content hashes and review hashes strictly synchronized.
func OptimizeModule(mod *IRModule) (*IRModule, error) {
	if mod == nil {
		return nil, fmt.Errorf("cannot optimize nil IR module")
	}

	out := *mod
	out.Functions = make([]IRFunction, len(mod.Functions))
	for i, fn := range mod.Functions {
		fnCopy := fn
		fnCopy.Body = optimizeStmts(fn.Body)
		out.Functions[i] = fnCopy
	}

	out.Tests = make([]IRTest, len(mod.Tests))
	for i, tst := range mod.Tests {
		tstCopy := tst
		tstCopy.Body = optimizeStmts(tst.Body)
		out.Tests[i] = tstCopy
	}

	out.Graphs = make([]IRGraph, len(mod.Graphs))
	for gi, g := range mod.Graphs {
		optG, err := optimizeGraph(g)
		if err != nil {
			return nil, err
		}
		out.Graphs[gi] = optG
	}

	reviewPayload := map[string]any{
		"module":       out.Module,
		"capabilities": out.Capabilities,
		"roles":        out.Roles,
		"agents":       out.Agents,
		"budgets":      out.Budgets,
		"rules":        out.Rules,
		"graphs":       out.Graphs,
	}
	canon, err := blackbox.Canonicalize(reviewPayload)
	if err != nil {
		return nil, fmt.Errorf("recompute review sha256: %w", err)
	}
	sum := sha256.Sum256(canon)
	out.ReviewSHA256 = hex.EncodeToString(sum[:])
	return &out, nil
}

func optimizeGraph(g IRGraph) (IRGraph, error) {
	nodes := make([]IRNode, len(g.Nodes))
	for i, n := range g.Nodes {
		nc := n
		if len(n.Inputs) > 0 {
			nc.Inputs = make([]IRExpr, len(n.Inputs))
			for ai, in := range n.Inputs {
				nc.Inputs[ai] = optimizeExpr(in)
			}
		}
		if len(n.LoopInit) > 0 {
			nc.LoopInit = make(map[string]IRExpr, len(n.LoopInit))
			for k, v := range n.LoopInit {
				nc.LoopInit[k] = optimizeExpr(v)
			}
		}
		if len(n.Body) > 0 {
			nc.Body = optimizeStmts(n.Body)
		}
		if n.When != nil {
			w := optimizeExpr(*n.When)
			nc.When = &w
		}
		nodes[i] = nc
	}

	// Mark nodes reachable from ResultNode or carrying effects/control flow.
	byID := make(map[string]IRNode, len(nodes))
	for _, n := range nodes {
		byID[n.ID] = n
	}
	needed := make(map[string]bool, len(nodes))
	var mark func(id string)
	mark = func(id string) {
		if id == "" || needed[id] {
			return
		}
		n, ok := byID[id]
		if !ok {
			return
		}
		needed[id] = true
		for _, dep := range n.DependsOn {
			mark(dep)
		}
		for _, in := range n.Inputs {
			markExprFutures(in, mark)
		}
		for _, v := range n.LoopInit {
			markExprFutures(v, mark)
		}
		if n.When != nil {
			markExprFutures(*n.When, mark)
		}
		if len(n.Body) > 0 {
			markStmtsFutures(n.Body, mark)
		}
	}
	mark(g.ResultNode)
	for _, n := range nodes {
		if !isPureDiscardableNode(n) {
			mark(n.ID)
		}
	}

	pruned := make([]IRNode, 0, len(nodes))
	for _, n := range nodes {
		if needed[n.ID] {
			pruned = append(pruned, n)
		}
	}

	order, err := topoSortNodes(pruned)
	if err != nil {
		return IRGraph{}, fmt.Errorf("graph %q post-opt topo sort: %w", g.Name, err)
	}
	hashByID := make(map[string]string, len(pruned))
	for _, idx := range order {
		n := &pruned[idx]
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
			return IRGraph{}, fmt.Errorf("rehash node %s: %w", n.ID, err)
		}
		sum := sha256.Sum256(canon)
		n.ContentHash = hex.EncodeToString(sum[:])
		hashByID[n.ID] = n.ContentHash
	}

	outG := g
	outG.Nodes = pruned
	graphCanon, err := blackbox.Canonicalize(map[string]any{
		"name":   outG.Name,
		"nodes":  outG.Nodes,
		"caps":   outG.Caps,
		"budget": outG.Budget,
		"agents": outG.Agents,
	})
	if err != nil {
		return IRGraph{}, err
	}
	gSum := sha256.Sum256(graphCanon)
	outG.ReviewSHA256 = hex.EncodeToString(gSum[:])
	return outG, nil
}

func isPureDiscardableNode(n IRNode) bool {
	if n.Op == "const" {
		return true
	}
	return n.Op == "pure_call" && n.Capability == "" && n.Symbol != "__index_set" && n.Symbol != "__field_set"
}

func markExprFutures(e IRExpr, mark func(string)) {
	if e.Kind == "future" && e.Future != nil {
		mark(e.Future.Node)
	}
	for _, a := range e.Args {
		markExprFutures(a, mark)
	}
	for _, ent := range e.Entries {
		markExprFutures(ent.Key, mark)
		markExprFutures(ent.Value, mark)
	}
	for _, f := range e.Fields {
		markExprFutures(f.Value, mark)
	}
	if e.Cond != nil {
		markExprFutures(*e.Cond, mark)
	}
	markStmtsFutures(e.Then, mark)
	markStmtsFutures(e.Else, mark)
	for _, arm := range e.Arms {
		if arm.Guard != nil {
			markExprFutures(*arm.Guard, mark)
		}
		markExprFutures(arm.Body, mark)
		markStmtsFutures(arm.Stmts, mark)
	}
}

func markStmtsFutures(stmts []IRStmt, mark func(string)) {
	for _, st := range stmts {
		for _, a := range st.Args {
			markExprFutures(a, mark)
		}
		if st.Expr != nil {
			markExprFutures(*st.Expr, mark)
		}
		if st.Mod != nil && st.Mod.When != nil {
			markExprFutures(*st.Mod.When, mark)
		}
		if len(st.Body) > 0 {
			markStmtsFutures(st.Body, mark)
		}
	}
}

func optimizeStmts(stmts []IRStmt) []IRStmt {
	if len(stmts) == 0 {
		return nil
	}
	out := make([]IRStmt, 0, len(stmts))
	for _, st := range stmts {
		ns := st
		if len(st.Args) > 0 {
			ns.Args = make([]IRExpr, len(st.Args))
			for i, a := range st.Args {
				ns.Args[i] = optimizeExpr(a)
			}
		}
		if st.Expr != nil {
			e := optimizeExpr(*st.Expr)
			ns.Expr = &e
		}
		if st.Mod != nil {
			mc := *st.Mod
			if st.Mod.When != nil {
				w := optimizeExpr(*st.Mod.When)
				mc.When = &w
			}
			ns.Mod = &mc
		}
		if len(st.Body) > 0 {
			ns.Body = optimizeStmts(st.Body)
		}
		// Fold constant while(false)
		if ns.Kind == "while" && ns.Expr != nil && ns.Expr.Kind == "lit" && ns.Expr.LitKind == "bool" {
			if b, ok := ns.Expr.Value.(bool); ok && !b {
				continue
			}
		}
		// Simplify constant if-statement used as statement expression
		if ns.Kind == "expr" && ns.Expr != nil && ns.Expr.Kind == "if" && ns.Expr.Cond != nil &&
			ns.Expr.Cond.Kind == "lit" && ns.Expr.Cond.LitKind == "bool" {
			if b, ok := ns.Expr.Cond.Value.(bool); ok {
				var branch []IRStmt
				if b {
					branch = ns.Expr.Then
				} else {
					branch = ns.Expr.Else
				}
				terminated := false
				for _, bs := range branch {
					out = append(out, bs)
					if bs.Kind == "return" || bs.Kind == "break" || bs.Kind == "continue" {
						terminated = true
						break
					}
				}
				if terminated {
					break
				}
				continue
			}
		}
		out = append(out, ns)
		if ns.Kind == "return" || ns.Kind == "break" || ns.Kind == "continue" {
			break
		}
	}
	return out
}

func optimizeExpr(e IRExpr) IRExpr {
	switch e.Kind {
	case "list":
		out := e
		out.Args = optimizeExprSlice(e.Args)
		return out
	case "map":
		out := e
		out.Entries = make([]IRMapEntry, len(e.Entries))
		for i, ent := range e.Entries {
			out.Entries[i] = IRMapEntry{
				Key:   optimizeExpr(ent.Key),
				Value: optimizeExpr(ent.Value),
			}
		}
		return out
	case "struct":
		out := e
		out.Fields = make([]IRFieldInit, len(e.Fields))
		for i, f := range e.Fields {
			out.Fields[i] = IRFieldInit{Name: f.Name, Value: optimizeExpr(f.Value)}
		}
		return out
	case "lambda":
		out := e
		out.Then = optimizeStmts(e.Then)
		return out
	case "field", "verify", "try":
		out := e
		out.Args = optimizeExprSlice(e.Args)
		return out
	case "index":
		out := e
		out.Args = optimizeExprSlice(e.Args)
		return out
	case "call":
		out := e
		if e.Cond != nil {
			c := optimizeExpr(*e.Cond)
			out.Cond = &c
		}
		out.Args = optimizeExprSlice(e.Args)
		return out
	case "unary":
		if len(e.Args) != 1 {
			return e
		}
		a := optimizeExpr(e.Args[0])
		if a.Kind == "lit" {
			switch e.Name {
			case "!":
				if a.LitKind == "bool" {
					b, _ := a.Value.(bool)
					return IRExpr{Kind: "lit", LitKind: "bool", Value: !b}
				}
			case "-":
				if a.LitKind == "int" {
					if iv, ok := a.Value.(int64); ok {
						return IRExpr{Kind: "lit", LitKind: "int", Value: -iv}
					}
				} else if a.LitKind == "float" {
					if fv, ok := a.Value.(float64); ok {
						return IRExpr{Kind: "lit", LitKind: "float", Value: -fv}
					}
				}
			}
		}
		if a.Kind == "unary" && a.Name == e.Name && len(a.Args) == 1 && (e.Name == "!" || e.Name == "-") {
			return a.Args[0]
		}
		return IRExpr{Kind: "unary", Name: e.Name, Args: []IRExpr{a}}

	case "binary":
		if len(e.Args) != 2 {
			return e
		}
		l := optimizeExpr(e.Args[0])
		r := optimizeExpr(e.Args[1])
		if folded, ok := foldBinaryConst(e.Name, l, r); ok {
			return folded
		}
		// Algebraic identities (only when remaining side is pure / side-effect free).
		switch e.Name {
		case "+":
			if (isIntLitZero(r) || isFloatLitZero(r)) && isPureSideEffectFree(l) {
				return l
			}
			if (isIntLitZero(l) || isFloatLitZero(l)) && isPureSideEffectFree(r) {
				return r
			}
			if isStrLitEmpty(r) && isPureSideEffectFree(l) {
				return l
			}
			if isStrLitEmpty(l) && isPureSideEffectFree(r) {
				return r
			}
		case "-":
			if isIntLitZero(r) || isFloatLitZero(r) {
				return l
			}
		case "*":
			if isIntLitOne(r) || isFloatLitOne(r) {
				return l
			}
			if isIntLitOne(l) || isFloatLitOne(l) {
				return r
			}
			if (isIntLitZero(l) && isPureSideEffectFree(r)) || (isIntLitZero(r) && isPureSideEffectFree(l)) {
				return IRExpr{Kind: "lit", LitKind: "int", Value: int64(0)}
			}
		case "/":
			if isIntLitOne(r) || isFloatLitOne(r) {
				return l
			}
		case "&&":
			if l.Kind == "lit" && l.LitKind == "bool" {
				if b, ok := l.Value.(bool); ok {
					if !b {
						return IRExpr{Kind: "lit", LitKind: "bool", Value: false}
					}
					return r
				}
			}
			if r.Kind == "lit" && r.LitKind == "bool" && isPureSideEffectFree(l) {
				if b, ok := r.Value.(bool); ok {
					if b {
						return l
					}
					return IRExpr{Kind: "lit", LitKind: "bool", Value: false}
				}
			}
		case "||":
			if l.Kind == "lit" && l.LitKind == "bool" {
				if b, ok := l.Value.(bool); ok {
					if b {
						return IRExpr{Kind: "lit", LitKind: "bool", Value: true}
					}
					return r
				}
			}
			if r.Kind == "lit" && r.LitKind == "bool" && isPureSideEffectFree(l) {
				if b, ok := r.Value.(bool); ok {
					if b {
						return IRExpr{Kind: "lit", LitKind: "bool", Value: true}
					}
					return l
				}
			}
		}
		return IRExpr{Kind: "binary", Name: e.Name, Args: []IRExpr{l, r}}

	case "if":
		var cond IRExpr
		if e.Cond != nil {
			cond = optimizeExpr(*e.Cond)
		}
		thenS := optimizeStmts(e.Then)
		elseS := optimizeStmts(e.Else)
		if cond.Kind == "lit" && cond.LitKind == "bool" {
			if b, ok := cond.Value.(bool); ok {
				if b && len(thenS) == 1 && thenS[0].Kind == "expr" && thenS[0].Expr != nil {
					return *thenS[0].Expr
				}
				if !b && len(elseS) == 1 && elseS[0].Kind == "expr" && elseS[0].Expr != nil {
					return *elseS[0].Expr
				}
			}
		}
		return IRExpr{Kind: "if", Cond: &cond, Then: thenS, Else: elseS}

	case "match":
		out := e
		if e.Cond != nil {
			c := optimizeExpr(*e.Cond)
			out.Cond = &c
		}
		arms := make([]IRMatchArm, 0, len(e.Arms))
		for _, arm := range e.Arms {
			ac := arm
			if arm.Guard != nil {
				g := optimizeExpr(*arm.Guard)
				ac.Guard = &g
				if g.Kind == "lit" && g.LitKind == "bool" {
					if gb, ok := g.Value.(bool); ok {
						if !gb {
							continue
						}
						ac.Guard = nil
					}
				}
			}
			if arm.Body.Kind != "" {
				ac.Body = optimizeExpr(arm.Body)
			}
			if len(arm.Stmts) > 0 {
				ac.Stmts = optimizeStmts(arm.Stmts)
			}
			arms = append(arms, ac)
			if ac.Guard == nil && (ac.Pattern == "_" || (ac.EnumName == "" && ac.LitKind == "" && len(ac.Binds) == 0 && len(ac.Pattern) > 0 && ac.Pattern[0] >= 'a' && ac.Pattern[0] <= 'z')) {
				break
			}
		}
		if out.Cond != nil && out.Cond.Kind == "lit" {
			subjPat := fmt.Sprint(out.Cond.Value)
			for _, arm := range arms {
				if arm.LitKind != "" && arm.LitKind == out.Cond.LitKind {
					if arm.Pattern != subjPat {
						continue
					}
					if arm.Guard == nil && len(arm.Stmts) == 0 && arm.Body.Kind != "" {
						return arm.Body
					}
					break
				}
				if arm.Pattern == "_" && arm.Guard == nil && len(arm.Stmts) == 0 && arm.Body.Kind != "" {
					return arm.Body
				}
				break
			}
		}
		out.Arms = arms
		return out
	}
	return e
}

func optimizeExprSlice(in []IRExpr) []IRExpr {
	if len(in) == 0 {
		return nil
	}
	out := make([]IRExpr, len(in))
	for i, e := range in {
		out[i] = optimizeExpr(e)
	}
	return out
}

func isIntLitZero(e IRExpr) bool {
	if e.Kind == "lit" && e.LitKind == "int" {
		v, ok := e.Value.(int64)
		return ok && v == 0
	}
	return false
}

func isIntLitOne(e IRExpr) bool {
	if e.Kind == "lit" && e.LitKind == "int" {
		v, ok := e.Value.(int64)
		return ok && v == 1
	}
	return false
}

func isFloatLitZero(e IRExpr) bool {
	if e.Kind == "lit" && e.LitKind == "float" {
		v, ok := e.Value.(float64)
		return ok && v == 0
	}
	return false
}

func isFloatLitOne(e IRExpr) bool {
	if e.Kind == "lit" && e.LitKind == "float" {
		v, ok := e.Value.(float64)
		return ok && v == 1
	}
	return false
}

func isStrLitEmpty(e IRExpr) bool {
	if e.Kind == "lit" && e.LitKind == "string" {
		s, ok := e.Value.(string)
		return ok && s == ""
	}
	return false
}

func isPureSideEffectFree(e IRExpr) bool {
	switch e.Kind {
	case "lit", "var", "enum_unit":
		return true
	case "unary", "binary":
		for _, a := range e.Args {
			if !isPureSideEffectFree(a) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func foldBinaryConst(op string, l, r IRExpr) (IRExpr, bool) {
	if l.Kind != "lit" || r.Kind != "lit" {
		return IRExpr{}, false
	}
	if l.LitKind == "int" && r.LitKind == "int" {
		lv, lok := l.Value.(int64)
		rv, rok := r.Value.(int64)
		if !lok || !rok {
			return IRExpr{}, false
		}
		switch op {
		case "+":
			return IRExpr{Kind: "lit", LitKind: "int", Value: lv + rv}, true
		case "-":
			return IRExpr{Kind: "lit", LitKind: "int", Value: lv - rv}, true
		case "*":
			return IRExpr{Kind: "lit", LitKind: "int", Value: lv * rv}, true
		case "/":
			if rv == 0 {
				return IRExpr{}, false
			}
			return IRExpr{Kind: "lit", LitKind: "int", Value: lv / rv}, true
		case "%":
			if rv == 0 {
				return IRExpr{}, false
			}
			return IRExpr{Kind: "lit", LitKind: "int", Value: lv % rv}, true
		case "==":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv == rv}, true
		case "!=":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv != rv}, true
		case "<":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv < rv}, true
		case "<=":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv <= rv}, true
		case ">":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv > rv}, true
		case ">=":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv >= rv}, true
		}
	}
	if l.LitKind == "float" && r.LitKind == "float" {
		lv, lok := l.Value.(float64)
		rv, rok := r.Value.(float64)
		if !lok || !rok {
			return IRExpr{}, false
		}
		switch op {
		case "+":
			return IRExpr{Kind: "lit", LitKind: "float", Value: lv + rv}, true
		case "-":
			return IRExpr{Kind: "lit", LitKind: "float", Value: lv - rv}, true
		case "*":
			return IRExpr{Kind: "lit", LitKind: "float", Value: lv * rv}, true
		case "/":
			if rv == 0 {
				return IRExpr{}, false
			}
			return IRExpr{Kind: "lit", LitKind: "float", Value: lv / rv}, true
		case "==":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv == rv}, true
		case "!=":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv != rv}, true
		case "<":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv < rv}, true
		case "<=":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv <= rv}, true
		case ">":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv > rv}, true
		case ">=":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv >= rv}, true
		}
	}
	if l.LitKind == "string" && r.LitKind == "string" {
		lv, _ := l.Value.(string)
		rv, _ := r.Value.(string)
		switch op {
		case "+":
			return IRExpr{Kind: "lit", LitKind: "string", Value: lv + rv}, true
		case "==":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv == rv}, true
		case "!=":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv != rv}, true
		}
	}
	if l.LitKind == "bool" && r.LitKind == "bool" {
		lv, _ := l.Value.(bool)
		rv, _ := r.Value.(bool)
		switch op {
		case "==", "!=":
			eq := lv == rv
			if op == "!=" {
				eq = !eq
			}
			return IRExpr{Kind: "lit", LitKind: "bool", Value: eq}, true
		case "&&":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv && rv}, true
		case "||":
			return IRExpr{Kind: "lit", LitKind: "bool", Value: lv || rv}, true
		}
	}
	return IRExpr{}, false
}
