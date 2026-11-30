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
		return m
	case "list":
		items := make([]any, len(e.Args))
		for i, a := range e.Args {
			items[i] = exprToPOGValue(a, params)
		}
		return items
	case "struct":
		m := map[string]any{"_type": e.Name}
		for _, f := range e.Fields {
			m[f.Name] = exprToPOGValue(f.Value, params)
		}
		return m
	case "binary":
		return map[string]any{
			"$op":   e.Name,
			"left":  exprToPOGValue(e.Args[0], params),
			"right": exprToPOGValue(e.Args[1], params),
		}
	case "unary":
		return map[string]any{
			"$op": e.Name,
			"arg": exprToPOGValue(e.Args[0], params),
		}
	case "call":
		args := make([]any, len(e.Args))
		for i, a := range e.Args {
			args[i] = exprToPOGValue(a, params)
		}
		return map[string]any{
			"$call": e.Name,
			"args":  args,
		}
	case "verify":
		return map[string]any{
			"$verify": exprToPOGValue(e.Args[0], params),
		}
	default:
		return map[string]any{"$expr": e.Kind}
	}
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
		ok := true
		for _, st := range fn.Body {
			if st.Kind == "require_approval" {
				rejected = append(rejected, fmt.Sprintf("%s: approval gates require workflow runtime", fn.Name))
				ok = false
				break
			}
			if st.Expr != nil && strings.Contains(st.Expr.Kind, "match") {
				// Pure Matrix supports structural branching via if/else cleanly; note match lowering here.
				continue
			}
		}
		if ok {
			pure = append(pure, fn.Name)
		}
	}
	return pure, rejected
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
