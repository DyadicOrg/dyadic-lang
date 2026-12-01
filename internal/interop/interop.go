// Package interop bridges dyadic.ir/1 modules to Dyadic Server /v1/pog request payloads
// and checks compatibility with pure Matrix (.dm) expressions.
package interop

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/DyadicOrg/dyadic-lang/internal/ir"
)

type POGNode struct {
	ID               string         `json:"id"`
	Op               string         `json:"op"`
	Symbol           string         `json:"symbol,omitempty"`
	Capability       string         `json:"capability,omitempty"`
	Risk             string         `json:"risk,omitempty"`
	Speculate        bool           `json:"speculate,omitempty"`
	ApprovalRequired bool           `json:"approval_required,omitempty"`
	Args             []any          `json:"args,omitempty"`
	DependsOn        []string       `json:"depends_on,omitempty"`
	Condition        any            `json:"condition,omitempty"`
	Retry            int            `json:"retry,omitempty"`
	BackoffMS        int64          `json:"backoff_ms,omitempty"`
	TimeoutMS        int64          `json:"timeout_ms,omitempty"`
	OnFailure        string         `json:"on_failure,omitempty"`
	ContentHash      string         `json:"content_hash"`
	Meta             map[string]any `json:"meta,omitempty"`
}

type POGPlan struct {
	Schema     string         `json:"schema"`
	Module     string         `json:"module"`
	Graph      string         `json:"graph"`
	ReviewSHA  string         `json:"review_sha256"`
	ResultNode string         `json:"result_node,omitempty"`
	Config     map[string]any `json:"config"`
	Budget     ir.IRBudget    `json:"budget"`
	Nodes      []POGNode      `json:"nodes"`
}

// ExportPOG exports an IRGraph into Dyadic Server /v1/pog JSON plan form.
func ExportPOG(mod *ir.IRModule, graphName string, params map[string]any) (*POGPlan, error) {
	if mod == nil {
		return nil, fmt.Errorf("nil IR module")
	}
	var target *ir.IRGraph
	if graphName == "" && len(mod.Graphs) > 0 {
		target = &mod.Graphs[0]
	} else {
		for i := range mod.Graphs {
			if mod.Graphs[i].Name == graphName {
				target = &mod.Graphs[i]
				break
			}
		}
	}
	if target == nil {
		return nil, fmt.Errorf("graph %q not found in IR module %q", graphName, mod.Module)
	}

	nodes := make([]POGNode, 0, len(target.Nodes))
	for _, n := range target.Nodes {
		args := make([]any, 0, len(n.Inputs))
		for _, in := range n.Inputs {
			args = append(args, exprToPOGValue(in, params))
		}
		var cond any
		if n.When != nil {
			cond = exprToPOGValue(*n.When, params)
		}
		var meta map[string]any
		if n.Op == "loop" || len(n.LoopInit) > 0 || len(n.LoopOut) > 0 || len(n.Body) > 0 || n.TaintedOutput {
			meta = map[string]any{}
			if len(n.LoopInit) > 0 {
				initProj := make(map[string]any, len(n.LoopInit))
				for k, v := range n.LoopInit {
					initProj[k] = exprToPOGValue(v, params)
				}
				meta["loop_init"] = initProj
			}
			if len(n.LoopOut) > 0 {
				meta["loop_out"] = append([]string(nil), n.LoopOut...)
			}
			if len(n.Body) > 0 {
				meta["body"] = stmtsToPOG(n.Body, params)
			}
			if n.TaintedOutput {
				meta["tainted_output"] = true
			}
		}
		nodes = append(nodes, POGNode{
			ID:               n.ID,
			Op:               n.Op,
			Symbol:           n.Symbol,
			Capability:       n.Capability,
			Risk:             n.Risk,
			Speculate:        n.Speculatable,
			ApprovalRequired: n.Op == "approval_gate",
			Args:             args,
			DependsOn:        append([]string(nil), n.DependsOn...),
			Condition:        cond,
			Retry:            n.Retry,
			BackoffMS:        n.BackoffMS,
			TimeoutMS:        n.TimeoutMS,
			OnFailure:        n.OnFailure,
			ContentHash:      n.ContentHash,
			Meta:             meta,
		})
	}

	return &POGPlan{
		Schema:     "dyadic.pog.plan/1",
		Module:     mod.Module,
		Graph:      target.Name,
		ReviewSHA:  target.ReviewSHA256,
		ResultNode: target.ResultNode,
		Config: map[string]any{
			"mode":  mod.SystemMode,
			"audit": mod.SystemAudit,
		},
		Budget: target.Budget,
		Nodes:  nodes,
	}, nil
}

func exprToPOGValue(e ir.IRExpr, params map[string]any) any {
	switch e.Kind {
	case "lit":
		return e.Value
	case "var":
		if params != nil {
			if v, ok := params[e.Name]; ok {
				return v
			}
		}
		return map[string]any{"$param": e.Name}
	case "future":
		if e.Future == nil {
			return nil
		}
		m := map[string]any{"$future": e.Future.Node}
		if e.Future.Field != "" {
			m["field"] = e.Future.Field
		}
		if e.Future.Index != nil {
			m["index"] = *e.Future.Index
		}
		return m
	case "list":
		items := make([]any, len(e.Args))
		for i, a := range e.Args {
			items[i] = exprToPOGValue(a, params)
		}
		return items
	case "map":
		entries := make([]any, len(e.Entries))
		for i, ent := range e.Entries {
			entries[i] = map[string]any{
				"key":   exprToPOGValue(ent.Key, params),
				"value": exprToPOGValue(ent.Value, params),
			}
		}
		return map[string]any{"$map": entries}
	case "struct":
		m := map[string]any{"_type": e.Name}
		for _, f := range e.Fields {
			m[f.Name] = exprToPOGValue(f.Value, params)
		}
		return m
	case "enum_unit":
		return map[string]any{"$enum_unit": e.Name}
	case "lambda":
		ps := make([]string, len(e.Params))
		for i, p := range e.Params {
			if p.Type != "" {
				ps[i] = p.Name + ": " + p.Type
			} else {
				ps[i] = p.Name
			}
		}
		return map[string]any{
			"$lambda": ps,
			"body":    stmtsToPOG(e.Then, params),
		}
	case "binary":
		if len(e.Args) < 2 {
			return map[string]any{"$op": e.Name}
		}
		return map[string]any{
			"$op":   e.Name,
			"left":  exprToPOGValue(e.Args[0], params),
			"right": exprToPOGValue(e.Args[1], params),
		}
	case "unary":
		if len(e.Args) < 1 {
			return map[string]any{"$op": e.Name}
		}
		return map[string]any{
			"$op": e.Name,
			"arg": exprToPOGValue(e.Args[0], params),
		}
	case "field":
		if len(e.Args) < 1 {
			return map[string]any{"$field": e.Name}
		}
		return map[string]any{
			"$field": e.Name,
			"target": exprToPOGValue(e.Args[0], params),
		}
	case "index":
		if len(e.Args) < 2 {
			return map[string]any{"$index": nil}
		}
		return map[string]any{
			"$index": exprToPOGValue(e.Args[1], params),
			"target": exprToPOGValue(e.Args[0], params),
		}
	case "call":
		args := make([]any, len(e.Args))
		for i, a := range e.Args {
			args[i] = exprToPOGValue(a, params)
		}
		if e.Name == "" && e.Cond != nil {
			return map[string]any{
				"$call_expr": exprToPOGValue(*e.Cond, params),
				"args":       args,
			}
		}
		return map[string]any{
			"$call": e.Name,
			"args":  args,
		}
	case "verify":
		if len(e.Args) < 1 {
			return map[string]any{"$verify": nil}
		}
		return map[string]any{
			"$verify": exprToPOGValue(e.Args[0], params),
		}
	case "try":
		if len(e.Args) < 1 {
			return map[string]any{"$try": nil}
		}
		return map[string]any{
			"$try": exprToPOGValue(e.Args[0], params),
		}
	case "if":
		var condVal any
		if e.Cond != nil {
			condVal = exprToPOGValue(*e.Cond, params)
		}
		return map[string]any{
			"$if":  condVal,
			"then": stmtsToPOG(e.Then, params),
			"else": stmtsToPOG(e.Else, params),
		}
	case "match":
		var targetVal any
		if e.Cond != nil {
			targetVal = exprToPOGValue(*e.Cond, params)
		} else if len(e.Args) > 0 {
			targetVal = exprToPOGValue(e.Args[0], params)
		}
		arms := make([]any, len(e.Arms))
		for i, arm := range e.Arms {
			am := map[string]any{
				"pattern": arm.Pattern,
			}
			if arm.EnumName != "" {
				am["enum_name"] = arm.EnumName
			}
			if arm.Bind != "" {
				am["bind"] = arm.Bind
			}
			if len(arm.Binds) > 0 {
				am["binds"] = append([]string(nil), arm.Binds...)
			}
			if arm.Guard != nil {
				am["guard"] = exprToPOGValue(*arm.Guard, params)
			}
			if len(arm.Stmts) > 0 {
				am["stmts"] = stmtsToPOG(arm.Stmts, params)
			} else if arm.Body.Kind != "" {
				am["body"] = exprToPOGValue(arm.Body, params)
			}
			arms[i] = am
		}
		return map[string]any{
			"$match": targetVal,
			"arms":   arms,
		}
	default:
		return map[string]any{"$expr": e.Kind}
	}
}

func stmtsToPOG(stmts []ir.IRStmt, params map[string]any) []map[string]any {
	if len(stmts) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(stmts))
	for _, st := range stmts {
		m := map[string]any{"kind": st.Kind}
		if st.Name != "" {
			m["name"] = st.Name
		}
		if st.IndexName != "" {
			m["index_name"] = st.IndexName
		}
		if len(st.Args) > 0 {
			args := make([]any, len(st.Args))
			for i, a := range st.Args {
				args[i] = exprToPOGValue(a, params)
			}
			m["args"] = args
		}
		if st.Expr != nil {
			m["expr"] = exprToPOGValue(*st.Expr, params)
		}
		if len(st.Body) > 0 {
			m["body"] = stmtsToPOG(st.Body, params)
		}
		if st.Reason != "" {
			m["reason"] = st.Reason
		}
		if st.Target != "" {
			m["target"] = st.Target
		}
		out = append(out, m)
	}
	return out
}

// CheckMatrixSubset reports which declarations in mod fit the deterministic pure Matrix (.dm) subset
// versus full Dyadic workflow graphs.
func CheckMatrixSubset(mod *ir.IRModule) (pure []string, rejected []string) {
	if mod == nil {
		return nil, nil
	}
	for _, fn := range mod.Functions {
		if fn.Effectful {
			rejected = append(rejected, fmt.Sprintf("%s: requires effect/workflow runtime (exceeds pure Matrix subset)", fn.Name))
			continue
		}
		if reason := checkMatrixStmtsReason(fn.Body); reason != "" {
			rejected = append(rejected, fmt.Sprintf("%s: %s", fn.Name, reason))
			continue
		}
		pure = append(pure, fn.Name)
	}
	return pure, rejected
}

func checkMatrixStmtsReason(stmts []ir.IRStmt) string {
	for _, st := range stmts {
		switch st.Kind {
		case "require_approval":
			return "approval gates require workflow runtime"
		case "assign", "index_assign", "field_assign":
			return fmt.Sprintf("imperative state mutation (%s) exceeds pure immutable Matrix subset", st.Kind)
		case "while", "break", "continue":
			return fmt.Sprintf("unbounded loop control (%s) exceeds deterministic bounded Matrix subset", st.Kind)
		}
		for _, a := range st.Args {
			if r := checkMatrixExprReason(&a); r != "" {
				return r
			}
		}
		if st.Expr != nil {
			if r := checkMatrixExprReason(st.Expr); r != "" {
				return r
			}
		}
		if r := checkMatrixStmtsReason(st.Body); r != "" {
			return r
		}
	}
	return ""
}

func checkMatrixExprReason(e *ir.IRExpr) string {
	if e == nil {
		return ""
	}
	switch e.Kind {
	case "future", "verify":
		return fmt.Sprintf("workflow runtime expression (%s) exceeds pure Matrix subset", e.Kind)
	case "lambda":
		if r := checkMatrixStmtsReason(e.Then); r != "" {
			return r
		}
	case "if":
		if r := checkMatrixExprReason(e.Cond); r != "" {
			return r
		}
		if r := checkMatrixStmtsReason(e.Then); r != "" {
			return r
		}
		if r := checkMatrixStmtsReason(e.Else); r != "" {
			return r
		}
	case "match":
		for _, arm := range e.Arms {
			if arm.Guard != nil {
				if r := checkMatrixExprReason(arm.Guard); r != "" {
					return r
				}
			}
			if r := checkMatrixStmtsReason(arm.Stmts); r != "" {
				return r
			}
			if arm.Body.Kind != "" {
				if r := checkMatrixExprReason(&arm.Body); r != "" {
					return r
				}
			}
		}
	}
	for i := range e.Args {
		if r := checkMatrixExprReason(&e.Args[i]); r != "" {
			return r
		}
	}
	for i := range e.Entries {
		if r := checkMatrixExprReason(&e.Entries[i].Key); r != "" {
			return r
		}
		if r := checkMatrixExprReason(&e.Entries[i].Value); r != "" {
			return r
		}
	}
	for i := range e.Fields {
		if r := checkMatrixExprReason(&e.Fields[i].Value); r != "" {
			return r
		}
	}
	return ""
}

// SubmitPOG posts a compiled /v1/pog execution plan to a Dyadic Server endpoint.
func SubmitPOG(ctx context.Context, endpoint, bearerToken string, plan *POGPlan) (map[string]any, error) {
	if plan == nil {
		return nil, fmt.Errorf("nil POG plan")
	}
	base := strings.TrimSpace(endpoint)
	if base == "" {
		return nil, fmt.Errorf("server endpoint URL is required")
	}
	targetURL := strings.TrimRight(base, "/")
	if !strings.HasSuffix(targetURL, "/v1/pog") {
		targetURL += "/v1/pog"
	}

	payload, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := strings.TrimSpace(bearerToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("POST %s returned HTTP %d: %s", targetURL, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{"status": resp.StatusCode}, nil
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil, fmt.Errorf("decode /v1/pog response: %w", err)
	}
	return decoded, nil
}
