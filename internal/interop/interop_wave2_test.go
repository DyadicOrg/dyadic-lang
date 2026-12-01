package interop

import (
	"strings"
	"testing"

	"github.com/DyadicOrg/dyadic-lang/internal/ir"
)

func TestExportPOGMatchSubjectAndMatrixDMFixes(t *testing.T) {
	subj := ir.IRExpr{Kind: "var", Name: "x"}
	mod := &ir.IRModule{
		Schema:       ir.SchemaVersion,
		Module:       "wave2",
		ArtifactKind: "program",
		Functions: []ir.IRFunction{
			{
				Name:       "classify",
				ReturnType: "Str",
				Params:     []ir.IRParam{{Name: "x", Type: "Int"}},
				Body: []ir.IRStmt{
					{
						Kind:      "for",
						IndexName: "idx",
						Name:      "item",
						Expr: &ir.IRExpr{
							Kind: "list",
							Args: []ir.IRExpr{
								{Kind: "lit", LitKind: "int", Value: int64(1)},
							},
						},
						Body: []ir.IRStmt{
							{
								Kind: "let",
								Name: "s",
								Expr: &ir.IRExpr{Kind: "lit", LitKind: "string", Value: "ok"},
							},
						},
					},
					{
						Kind: "return",
						Expr: &ir.IRExpr{
							Kind: "match",
							Cond: &subj,
							Arms: []ir.IRMatchArm{
								{
									Pattern: "1",
									LitKind: "int",
									Body:    ir.IRExpr{Kind: "lit", LitKind: "string", Value: "one"},
								},
								{
									Pattern: "_",
									Body:    ir.IRExpr{Kind: "lit", LitKind: "string", Value: "other"},
								},
							},
						},
					},
				},
			},
		},
		Graphs: []ir.IRGraph{
			{
				Name:   "main",
				Budget: ir.IRBudget{},
				Nodes: []ir.IRNode{
					{
						ID:   "n1",
						Op:   "return",
						Bind: "out",
						Inputs: []ir.IRExpr{
							{
								Kind: "match",
								Cond: &subj,
								Arms: []ir.IRMatchArm{
									{
										Pattern: "1",
										LitKind: "int",
										Body:    ir.IRExpr{Kind: "lit", LitKind: "string", Value: "matched"},
									},
									{
										Pattern: "_",
										Body:    ir.IRExpr{Kind: "lit", LitKind: "string", Value: "fallback"},
									},
								},
							},
						},
					},
				},
				ResultNode: "n1",
			},
		},
	}

	plan, err := ExportPOG(mod, "main", map[string]any{"x": int64(1)})
	if err != nil {
		t.Fatalf("ExportPOG failed: %v", err)
	}
	if len(plan.Nodes) != 1 || len(plan.Nodes[0].Args) != 1 {
		t.Fatalf("unexpected POG plan shape: %+v", plan)
	}
	m, ok := plan.Nodes[0].Args[0].(map[string]any)
	if !ok {
		t.Fatalf("expected map POG match expr, got %T", plan.Nodes[0].Args[0])
	}
	if m["$match"] != int64(1) {
		t.Fatalf("expected POG $match subject 1 from Cond, got %#v", m["$match"])
	}

	dm, err := ExportMatrixDM(mod)
	if err != nil {
		t.Fatalf("ExportMatrixDM failed: %v", err)
	}
	for _, want := range []string{
		"for idx, item in [1] {",
		`let s = "ok"`,
		"match x {",
		`"one"`,
	} {
		if !strings.Contains(dm, want) {
			t.Fatalf("expected Matrix DM output to contain %q, got:\n%s", want, dm)
		}
	}
}
