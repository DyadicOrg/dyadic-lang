package interop

import (
	"fmt"
	"strings"

	"github.com/DyadicOrg/dyadic-lang/internal/blackbox"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/runtime"
)

// ExportMatrixDM exports deterministic pure Matrix (.dm) function definitions from canonical dyadic.ir/1.
func ExportMatrixDM(mod *ir.IRModule) (string, error) {
	if mod == nil {
		return "", fmt.Errorf("nil IR module")
	}
	pureNames, rejected := CheckMatrixSubset(mod)
	pureSet := make(map[string]bool, len(pureNames))
	for _, name := range pureNames {
		pureSet[name] = true
	}

	var out strings.Builder
	out.WriteString(fmt.Sprintf("// Matrix subset exported from %s (schema %s)\n", mod.Module, mod.Schema))
	if mod.ReviewSHA256 != "" {
		out.WriteString(fmt.Sprintf("// review_sha256: %s\n", mod.ReviewSHA256))
	}

	exportedCount := 0
	for _, fn := range mod.Functions {
		if !pureSet[fn.Name] {
			continue
		}
		out.WriteByte('\n')
		params := make([]string, len(fn.Params))
		for i, p := range fn.Params {
			if p.Type != "" {
				params[i] = fmt.Sprintf("%s: %s", p.Name, p.Type)
			} else {
				params[i] = p.Name
			}
		}
		ret := fn.ReturnType
		if ret == "" {
			ret = "Void"
		}
		out.WriteString(fmt.Sprintf("fn %s(%s) -> %s {\n", fn.Name, strings.Join(params, ", "), ret))
		renderDMStmts(&out, fn.Body, "  ")
		out.WriteString("}\n")
		exportedCount++
	}

	if exportedCount == 0 {
		if len(rejected) > 0 {
			return "", fmt.Errorf("no Matrix-compatible pure functions in %s: %s", mod.Module, strings.Join(rejected, "; "))
		}
		return "", fmt.Errorf("no pure functions found to export in %s", mod.Module)
	}
	if len(rejected) > 0 {
		out.WriteString("\n// Rejected from pure Matrix export:\n")
		for _, r := range rejected {
			out.WriteString("//   - " + r + "\n")
		}
	}
	return out.String(), nil
}

func renderDMStmts(out *strings.Builder, stmts []ir.IRStmt, indent string) {
	for _, st := range stmts {
		switch st.Kind {
		case "let":
			out.WriteString(fmt.Sprintf("%slet %s = %s\n", indent, st.Name, renderDMExpr(st.Expr)))
		case "return":
			if st.Expr != nil {
				out.WriteString(fmt.Sprintf("%sreturn %s\n", indent, renderDMExpr(st.Expr)))
			} else {
				out.WriteString(fmt.Sprintf("%sreturn\n", indent))
			}
		case "for":
			if st.IndexName != "" {
				out.WriteString(fmt.Sprintf("%sfor %s, %s in %s {\n", indent, st.IndexName, st.Name, renderDMExpr(st.Expr)))
			} else {
				out.WriteString(fmt.Sprintf("%sfor %s in %s {\n", indent, st.Name, renderDMExpr(st.Expr)))
			}
			renderDMStmts(out, st.Body, indent+"  ")
			out.WriteString(fmt.Sprintf("%s}\n", indent))
		case "expr":
			out.WriteString(fmt.Sprintf("%s%s\n", indent, renderDMExpr(st.Expr)))
		}
	}
}

func renderDMExpr(e *ir.IRExpr) string {
	if e == nil {
		return "()"
	}
	switch e.Kind {
	case "lit":
		if e.LitKind == "str" || e.LitKind == "string" {
			return fmt.Sprintf("%q", fmt.Sprint(e.Value))
		}
		return fmt.Sprintf("%v", e.Value)
	case "var":
		return e.Name
	case "list":
		parts := make([]string, len(e.Args))
		for i := range e.Args {
			parts[i] = renderDMExpr(&e.Args[i])
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case "map":
		if len(e.Entries) == 0 {
			return "{:}"
		}
		parts := make([]string, len(e.Entries))
		for i := range e.Entries {
			parts[i] = renderDMExpr(&e.Entries[i].Key) + ": " + renderDMExpr(&e.Entries[i].Value)
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case "struct":
		parts := make([]string, len(e.Fields))
		for i, f := range e.Fields {
			parts[i] = f.Name + ": " + renderDMExpr(&f.Value)
		}
		return e.Name + " { " + strings.Join(parts, ", ") + " }"
	case "enum_unit":
		return e.Name
	case "unary":
		if len(e.Args) == 0 {
			return e.Name
		}
		return e.Name + renderDMExpr(&e.Args[0])
	case "binary":
		if len(e.Args) < 2 {
			return e.Name
		}
		return "(" + renderDMExpr(&e.Args[0]) + " " + e.Name + " " + renderDMExpr(&e.Args[1]) + ")"
	case "field":
		if len(e.Args) == 0 {
			return e.Name
		}
		return renderDMExpr(&e.Args[0]) + "." + e.Name
	case "index":
		if len(e.Args) < 2 {
			return "[]"
		}
		return renderDMExpr(&e.Args[0]) + "[" + renderDMExpr(&e.Args[1]) + "]"
	case "call":
		parts := make([]string, len(e.Args))
		for i := range e.Args {
			parts[i] = renderDMExpr(&e.Args[i])
		}
		callee := e.Name
		if callee == "" && e.Cond != nil {
			callee = "(" + renderDMExpr(e.Cond) + ")"
		}
		return callee + "(" + strings.Join(parts, ", ") + ")"
	case "try":
		if len(e.Args) == 0 {
			return "?"
		}
		return renderDMExpr(&e.Args[0]) + "?"
	case "lambda":
		ps := make([]string, len(e.Params))
		for i, p := range e.Params {
			ps[i] = p.Name
		}
		var body strings.Builder
		renderDMStmts(&body, e.Then, "")
		return "(" + strings.Join(ps, ", ") + ") => { " + strings.TrimSpace(body.String()) + " }"
	case "if":
		var tb, eb strings.Builder
		renderDMStmts(&tb, e.Then, "    ")
		renderDMStmts(&eb, e.Else, "    ")
		if len(e.Else) > 0 {
			return "if " + renderDMExpr(e.Cond) + " {\n" + tb.String() + "  } else {\n" + eb.String() + "  }"
		}
		return "if " + renderDMExpr(e.Cond) + " {\n" + tb.String() + "  }"
	case "match":
		var target string
		if e.Cond != nil {
			target = renderDMExpr(e.Cond)
		} else if len(e.Args) > 0 {
			target = renderDMExpr(&e.Args[0])
		}
		var sb strings.Builder
		sb.WriteString("match " + target + " {\n")
		for _, arm := range e.Arms {
			pat := arm.Pattern
			if arm.EnumName != "" && !strings.Contains(pat, ".") {
				pat = arm.EnumName + "." + pat
			}
			if len(arm.Binds) > 0 {
				pat += "(" + strings.Join(arm.Binds, ", ") + ")"
			} else if arm.Bind != "" {
				pat += "(" + arm.Bind + ")"
			}
			if arm.Guard != nil {
				pat += " when " + renderDMExpr(arm.Guard)
			}
			if len(arm.Stmts) > 0 {
				var ab strings.Builder
				renderDMStmts(&ab, arm.Stmts, "")
				sb.WriteString("    " + pat + " => " + strings.TrimSpace(ab.String()) + ",\n")
			} else {
				sb.WriteString("    " + pat + " => " + renderDMExpr(&arm.Body) + ",\n")
			}
		}
		sb.WriteString("  }")
		return sb.String()
	default:
		return e.Kind
	}
}

// ValidateIRSchema validates mod against the canonical schemas/ir.schema.json contract.
func ValidateIRSchema(mod *ir.IRModule) error {
	if mod == nil {
		return fmt.Errorf("ir schema error: module is nil")
	}
	if mod.Schema != ir.SchemaVersion {
		return fmt.Errorf("ir schema error: schema must be %q, got %q", ir.SchemaVersion, mod.Schema)
	}
	if strings.TrimSpace(mod.Module) == "" {
		return fmt.Errorf("ir schema error: module name must be non-empty")
	}
	switch mod.ArtifactKind {
	case "program", "library", "workflow":
	default:
		return fmt.Errorf("ir schema error: invalid artifact_kind %q", mod.ArtifactKind)
	}
	switch mod.SystemMode {
	case "enforce", "permissive", "observe":
	default:
		return fmt.Errorf("ir schema error: invalid system_mode %q", mod.SystemMode)
	}
	switch mod.SystemAudit {
	case "write_ahead", "best_effort":
	default:
		return fmt.Errorf("ir schema error: invalid system_audit %q", mod.SystemAudit)
	}
	if !isLowerSHA256Hex(mod.SourceSHA256) {
		return fmt.Errorf("ir schema error: source_sha256 %q must be 64 lowercase hex chars", mod.SourceSHA256)
	}
	if !isLowerSHA256Hex(mod.ReviewSHA256) {
		return fmt.Errorf("ir schema error: review_sha256 %q must be 64 lowercase hex chars", mod.ReviewSHA256)
	}
	for i, c := range mod.Capabilities {
		if c.Name == "" || c.Effect == "" {
			return fmt.Errorf("ir schema error: capability[%d] requires name and effect", i)
		}
		switch c.Risk {
		case "read", "safe", "mutate", "danger":
		default:
			return fmt.Errorf("ir schema error: capability %q invalid risk %q", c.Name, c.Risk)
		}
	}
	for i, r := range mod.Roles {
		if r.Name == "" || r.Model == "" {
			return fmt.Errorf("ir schema error: role[%d] requires name and model", i)
		}
	}
	for gi, g := range mod.Graphs {
		if g.Name == "" || g.ReturnType == "" || g.ReviewSHA256 == "" {
			return fmt.Errorf("ir schema error: graph[%d] missing required fields", gi)
		}
		seenIDs := make(map[string]bool, len(g.Nodes))
		for ni, n := range g.Nodes {
			if n.ID == "" {
				return fmt.Errorf("ir schema error: graph %q node[%d] empty id", g.Name, ni)
			}
			if seenIDs[n.ID] {
				return fmt.Errorf("ir schema error: graph %q duplicate node id %q", g.Name, n.ID)
			}
			seenIDs[n.ID] = true
			if !isLowerSHA256Hex(n.ContentHash) {
				return fmt.Errorf("ir schema error: graph %q node %q invalid content_hash %q", g.Name, n.ID, n.ContentHash)
			}
			switch n.Op {
			case "const", "pure_call", "effect_call", "speculate_read", "agent_run", "verify_taint", "approval_gate", "branch", "loop", "return":
			default:
				return fmt.Errorf("ir schema error: graph %q node %q invalid op %q", g.Name, n.ID, n.Op)
			}
			switch n.Risk {
			case "", "read", "safe", "mutate", "danger":
			default:
				return fmt.Errorf("ir schema error: graph %q node %q invalid risk %q", g.Name, n.ID, n.Risk)
			}
			if n.Retry < 0 || n.Retry > 5 {
				return fmt.Errorf("ir schema error: graph %q node %q retry %d outside [0,5]", g.Name, n.ID, n.Retry)
			}
			if n.BackoffMS < 0 || n.TimeoutMS < 0 {
				return fmt.Errorf("ir schema error: graph %q node %q negative backoff_ms/timeout_ms", g.Name, n.ID)
			}
			for _, dep := range n.DependsOn {
				if !seenIDs[dep] {
					return fmt.Errorf("ir schema error: graph %q node %q depends_on non-prior node %q", g.Name, n.ID, dep)
				}
			}
		}
	}
	return nil
}

// ValidateEvidenceSchema validates ev against the canonical schemas/evidence.schema.json contract.
func ValidateEvidenceSchema(ev *runtime.EvidenceBundle) error {
	if ev == nil {
		return fmt.Errorf("evidence schema error: evidence is nil")
	}
	if ev.Schema != "dyadic.evidence/1" {
		return fmt.Errorf("evidence schema error: schema must be %q, got %q", "dyadic.evidence/1", ev.Schema)
	}
	if strings.TrimSpace(ev.RunID) == "" || strings.TrimSpace(ev.Graph) == "" {
		return fmt.Errorf("evidence schema error: run_id and graph must be non-empty")
	}
	switch ev.Status {
	case "completed", "partial", "failed":
	default:
		return fmt.Errorf("evidence schema error: invalid status %q", ev.Status)
	}
	for i, f := range ev.Findings {
		if f.NodeID == "" || f.Symbol == "" {
			return fmt.Errorf("evidence schema error: finding[%d] requires node_id and symbol", i)
		}
		if !isLowerSHA256Hex(f.ValueDigest) {
			return fmt.Errorf("evidence schema error: finding[%d] value_digest %q must be 64 lowercase hex chars", i, f.ValueDigest)
		}
	}
	for i, c := range ev.Conflicts {
		if c.Topic == "" || c.Reason == "" {
			return fmt.Errorf("evidence schema error: conflict[%d] requires topic and reason", i)
		}
	}
	return nil
}

// ValidateBundleSchema checks both the signed blackbox bundle (if present) and evidence summary.
func ValidateBundleSchema(res *runtime.ExecutionResult) error {
	if res == nil {
		return fmt.Errorf("bundle schema error: execution result is nil")
	}
	if err := ValidateEvidenceSchema(&res.Evidence); err != nil {
		return err
	}
	if res.Bundle != nil {
		if res.Bundle.Format != blackbox.BundleFormat {
			return fmt.Errorf("bundle schema error: format must be %q, got %q", blackbox.BundleFormat, res.Bundle.Format)
		}
		if err := blackbox.VerifyBundle(res.Bundle); err != nil {
			return fmt.Errorf("bundle verification error: %w", err)
		}
	}
	return nil
}

func isLowerSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < 64; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
