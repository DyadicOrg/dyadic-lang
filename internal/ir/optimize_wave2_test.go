package ir

import (
	"testing"
)

func TestOptimizePreservesFuturesInsideBranchesAndLoops(t *testing.T) {
	fut1 := IRExpr{Kind: "future", Future: &FutureRef{Node: "n1"}}
	fut2 := IRExpr{Kind: "future", Future: &FutureRef{Node: "n2"}}
	fut3 := IRExpr{Kind: "future", Future: &FutureRef{Node: "n3"}}

	mod := &IRModule{
		Schema:       SchemaVersion,
		Module:       "opt_futures",
		ArtifactKind: "workflow",
		Graphs: []IRGraph{
			{
				Name:       "run",
				Workflow:   true,
				ResultNode: "n5",
				Nodes: []IRNode{
					{
						ID:     "n1",
						Bind:   "p_then",
						Op:     "const",
						Inputs: []IRExpr{{Kind: "lit", LitKind: "int", Value: int64(10)}},
					},
					{
						ID:     "n2",
						Bind:   "p_match",
						Op:     "pure_call",
						Symbol: "double",
						Inputs: []IRExpr{{Kind: "lit", LitKind: "int", Value: int64(21)}},
					},
					{
						ID:     "n3",
						Bind:   "p_loop",
						Op:     "const",
						Inputs: []IRExpr{{Kind: "lit", LitKind: "int", Value: int64(99)}},
					},
					{
						ID:   "n4",
						Bind: "loop_step",
						Op:   "loop",
						Body: []IRStmt{
							{
								Kind: "let",
								Name: "tmp",
								Expr: &fut3,
							},
						},
					},
					{
						ID:   "n5",
						Bind: "final",
						Op:   "return",
						Inputs: []IRExpr{
							{
								Kind: "if",
								Cond: &IRExpr{Kind: "var", Name: "flag"},
								Then: []IRStmt{
									{Kind: "expr", Expr: &fut1},
								},
								Else: []IRStmt{
									{
										Kind: "expr",
										Expr: &IRExpr{
											Kind: "match",
											Cond: &IRExpr{Kind: "var", Name: "choice"},
											Arms: []IRMatchArm{
												{
													Pattern: "0",
													LitKind: "int",
													Stmts: []IRStmt{
														{Kind: "expr", Expr: &fut2},
													},
												},
												{
													Pattern: "_",
													Body:    IRExpr{Kind: "lit", LitKind: "int", Value: int64(0)},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}

	opt, err := OptimizeModule(mod)
	if err != nil {
		t.Fatalf("OptimizeModule failed: %v", err)
	}
	if len(opt.Graphs) != 1 {
		t.Fatalf("expected 1 graph, got %d", len(opt.Graphs))
	}
	seen := map[string]bool{}
	for _, n := range opt.Graphs[0].Nodes {
		seen[n.ID] = true
	}
	for _, wantID := range []string{"n1", "n2", "n3", "n4", "n5"} {
		if !seen[wantID] {
			t.Fatalf("expected node %s to be preserved, got nodes %v", wantID, seen)
		}
	}
}

func TestOptimizeFloatAlgebraicIdentities(t *testing.T) {
	x := IRExpr{Kind: "var", Name: "x"}
	zeroF := IRExpr{Kind: "lit", LitKind: "float", Value: 0.0}
	oneF := IRExpr{Kind: "lit", LitKind: "float", Value: 1.0}

	cases := []struct {
		name string
		expr IRExpr
	}{
		{"x + 0.0", IRExpr{Kind: "binary", Name: "+", Args: []IRExpr{x, zeroF}}},
		{"0.0 + x", IRExpr{Kind: "binary", Name: "+", Args: []IRExpr{zeroF, x}}},
		{"x - 0.0", IRExpr{Kind: "binary", Name: "-", Args: []IRExpr{x, zeroF}}},
		{"x * 1.0", IRExpr{Kind: "binary", Name: "*", Args: []IRExpr{x, oneF}}},
		{"1.0 * x", IRExpr{Kind: "binary", Name: "*", Args: []IRExpr{oneF, x}}},
		{"x / 1.0", IRExpr{Kind: "binary", Name: "/", Args: []IRExpr{x, oneF}}},
		{"x / 1", IRExpr{Kind: "binary", Name: "/", Args: []IRExpr{x, {Kind: "lit", LitKind: "int", Value: int64(1)}}}},
	}
	for _, tc := range cases {
		got := optimizeExpr(tc.expr)
		if got.Kind != "var" || got.Name != "x" {
			t.Fatalf("%s: expected var x, got %+v", tc.name, got)
		}
	}

	// Impure call * 0.0 must NOT drop call (IEEE 754 NaN/Inf * 0.0 == NaN, side effects).
	impure := IRExpr{Kind: "call", Name: "risky"}
	mulZero := IRExpr{Kind: "binary", Name: "*", Args: []IRExpr{impure, zeroF}}
	got := optimizeExpr(mulZero)
	if got.Kind != "binary" {
		t.Fatalf("expected impure * 0.0 to remain binary, got %+v", got)
	}
}
