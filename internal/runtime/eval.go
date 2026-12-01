package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/DyadicOrg/dyadic-lang/internal/blackbox"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
)

type Closure struct {
	Params []ir.IRParam
	Body   []ir.IRStmt
	Env    map[string]any
}

type EnumValue struct {
	Enum    string `json:"_enum"`
	Variant string `json:"_variant"`
	Args    []any  `json:"_args,omitempty"`
}

func (e EnumValue) String() string {
	if len(e.Args) == 0 {
		return e.Enum + "." + e.Variant
	}
	parts := make([]string, len(e.Args))
	for i, a := range e.Args {
		parts[i] = asString(a)
	}
	return fmt.Sprintf("%s.%s(%s)", e.Enum, e.Variant, strings.Join(parts, ", "))
}

type TestResult struct {
	Name       string `json:"name"`
	Passed     bool   `json:"passed"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

type TestReport struct {
	Passed  int          `json:"passed"`
	Failed  int          `json:"failed"`
	Results []TestResult `json:"results"`
}

// RunTests executes all declared `test "name" { ... }` blocks inside mod.
func RunTests(ctx context.Context, mod *ir.IRModule, opts Options) (*TestReport, error) {
	if mod == nil {
		return nil, errors.New("cannot run tests on nil IR module")
	}
	report := &TestReport{}
	if len(mod.Tests) == 0 {
		return report, nil
	}

	enumsByID := make(map[string]ir.IREnum, len(mod.Enums))
	for _, en := range mod.Enums {
		enumsByID[en.Name] = en
	}
	capsByID := make(map[string]ir.IRCap, len(mod.Capabilities))
	for _, c := range mod.Capabilities {
		capsByID[c.Name] = c
	}
	rolesByID := make(map[string]ir.IRRole, len(mod.Roles))
	for _, r := range mod.Roles {
		rolesByID[r.Name] = r
	}
	funcsByID := make(map[string]ir.IRFunction, len(mod.Functions))
	for _, f := range mod.Functions {
		funcsByID[f.Name] = f
	}
	graphsBy := make(map[string]ir.IRGraph, len(mod.Graphs))
	for _, g := range mod.Graphs {
		graphsBy[g.Name] = g
	}
	rulesByID := make(map[string]string, len(mod.Rules))
	for _, r := range mod.Rules {
		rulesByID[r.Target] = r.Effect
	}

	var firstErr error
	for i, td := range mod.Tests {
		sandbox, _ := os.MkdirTemp("", "dyadic-test-*")
		runOpts := opts
		runOpts.SandboxDir = sandbox
		runOpts.AutoApprove = true
		if runOpts.Stdout == nil {
			runOpts.Stdout = &bytes.Buffer{}
		}
		rec, _ := blackbox.NewRecorder(fmt.Sprintf("test_%d", i+1), "test")
		mem, _ := NewMemoryStore("")
		sess := &runSession{
			mod:       mod,
			opts:      runOpts,
			capsByID:  capsByID,
			rolesByID: rolesByID,
			enumsByID: enumsByID,
			funcsByID: funcsByID,
			graphsBy:  graphsBy,
			rulesByID: rulesByID,
			recorder:  rec,
			memory:    mem,
			budget:    NewBudgetTracker(ir.IRBudget{Concurrency: 4}),
			approved:  make(map[string]bool),
			seenTopic: make(map[string][]EvidenceFinding),
		}
		synthGraph := ir.IRGraph{Name: "test:" + td.Name}
		for _, c := range mod.Capabilities {
			synthGraph.Caps = append(synthGraph.Caps, c.Name)
		}

		local := make(map[string]any)
		_, sig, err := execStmts(ctx, sess, &synthGraph, funcsByID, enumsByID, td.Body, local, nil, 0)
		_ = os.RemoveAll(sandbox)
		if err != nil {
			var ce controlErr
			if errors.As(err, &ce) && ce.sig == sigReturn {
				err = nil
			}
		}
		_ = sig

		tr := TestResult{Name: td.Name, Passed: err == nil}
		if err != nil {
			tr.Error = err.Error()
			report.Failed++
			if firstErr == nil {
				firstErr = fmt.Errorf("test %q failed: %w", td.Name, err)
			}
		} else {
			report.Passed++
		}
		report.Results = append(report.Results, tr)
	}
	return report, firstErr
}

func evalExpr(ctx context.Context, sess *runSession, g *ir.IRGraph, funcs map[string]ir.IRFunction, enums map[string]ir.IREnum, expr ir.IRExpr, env map[string]any, futures map[string]any, depth int) (any, error) {
	if depth > 2048 {
		return nil, errors.New("expression recursion limit exceeded")
	}
	switch expr.Kind {
	case "lit":
		if f, ok := expr.Value.(float64); ok && (math.IsNaN(f) || math.IsInf(f, 0)) {
			return nil, errors.New("non-finite float rejected by canonical value semantics")
		}
		return expr.Value, nil
	case "var":
		if v, ok := env[expr.Name]; ok {
			return v, nil
		}
		if fn, ok := funcs[expr.Name]; ok && !fn.Effectful {
			return &Closure{
				Params: fn.Params,
				Body:   fn.Body,
				Env:    map[string]any{},
			}, nil
		}
		return expr.Name, nil
	case "future":
		if expr.Future == nil {
			return nil, nil
		}
		val := futures[expr.Future.Node]
		if expr.Future.Field != "" {
			val = lookupField(val, expr.Future.Field)
		}
		return val, nil
	case "list":
		out := make([]any, len(expr.Args))
		for i, a := range expr.Args {
			v, err := evalExpr(ctx, sess, g, funcs, enums, a, env, futures, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	case "map":
		out := make(map[string]any, len(expr.Entries))
		for _, ent := range expr.Entries {
			k, err := evalExpr(ctx, sess, g, funcs, enums, ent.Key, env, futures, depth+1)
			if err != nil {
				return nil, err
			}
			v, err := evalExpr(ctx, sess, g, funcs, enums, ent.Value, env, futures, depth+1)
			if err != nil {
				return nil, err
			}
			out[asString(k)] = v
		}
		return out, nil
	case "lambda":
		return &Closure{
			Params: expr.Params,
			Body:   expr.Then,
			Env:    cloneMap(env),
		}, nil
	case "enum_unit":
		if dot := strings.LastIndexByte(expr.Name, '.'); dot > 0 {
			return EnumValue{Enum: expr.Name[:dot], Variant: expr.Name[dot+1:]}, nil
		}
		return expr.Name, nil
	case "struct":
		out := map[string]any{"_type": expr.Name}
		for _, f := range expr.Fields {
			v, err := evalExpr(ctx, sess, g, funcs, enums, f.Value, env, futures, depth+1)
			if err != nil {
				return nil, err
			}
			out[f.Name] = v
		}
		return out, nil
	case "verify":
		if len(expr.Args) == 0 {
			return nil, nil
		}
		return evalExpr(ctx, sess, g, funcs, enums, expr.Args[0], env, futures, depth+1)
	case "try":
		if len(expr.Args) == 0 {
			return nil, nil
		}
		inner, err := evalExpr(ctx, sess, g, funcs, enums, expr.Args[0], env, futures, depth+1)
		if err != nil {
			return nil, err
		}
		ev, ok := inner.(EnumValue)
		if !ok {
			return nil, fmt.Errorf("operator ? requires Result or Option enum value, got %T", inner)
		}
		if (ev.Enum == "Result" && ev.Variant == "Ok") || (ev.Enum == "Option" && ev.Variant == "Some") {
			if len(ev.Args) > 0 {
				return ev.Args[0], nil
			}
			return nil, nil
		}
		if (ev.Enum == "Result" && ev.Variant == "Err") || (ev.Enum == "Option" && ev.Variant == "None") {
			return nil, controlErr{sig: sigReturn, val: ev}
		}
		return nil, fmt.Errorf("operator ? unexpected enum variant %s.%s", ev.Enum, ev.Variant)
	case "unary":
		v, err := evalExpr(ctx, sess, g, funcs, enums, expr.Args[0], env, futures, depth+1)
		if err != nil {
			return nil, err
		}
		switch expr.Name {
		case "!", "not":
			return !asBool(v), nil
		case "-":
			if iv, ok := asInt64(v); ok {
				return -iv, nil
			}
			return -asFloat64(v), nil
		}
		return v, nil
	case "binary":
		l, err := evalExpr(ctx, sess, g, funcs, enums, expr.Args[0], env, futures, depth+1)
		if err != nil {
			return nil, err
		}
		if (expr.Name == "&&" || expr.Name == "and") && !asBool(l) {
			return false, nil
		}
		if (expr.Name == "||" || expr.Name == "or") && asBool(l) {
			return true, nil
		}
		r, err := evalExpr(ctx, sess, g, funcs, enums, expr.Args[1], env, futures, depth+1)
		if err != nil {
			return nil, err
		}
		return evalBinary(expr.Name, l, r)
	case "field":
		target, err := evalExpr(ctx, sess, g, funcs, enums, expr.Args[0], env, futures, depth+1)
		if err != nil {
			return nil, err
		}
		return lookupField(target, expr.Name), nil
	case "index":
		target, err := evalExpr(ctx, sess, g, funcs, enums, expr.Args[0], env, futures, depth+1)
		if err != nil {
			return nil, err
		}
		idx, err := evalExpr(ctx, sess, g, funcs, enums, expr.Args[1], env, futures, depth+1)
		if err != nil {
			return nil, err
		}
		switch col := target.(type) {
		case []any:
			i, _ := asInt64(idx)
			if int(i) >= 0 && int(i) < len(col) {
				return col[int(i)], nil
			}
			return nil, nil
		case map[string]any:
			return col[asString(idx)], nil
		case string:
			i, _ := asInt64(idx)
			runes := []rune(col)
			if int(i) >= 0 && int(i) < len(runes) {
				return string(runes[int(i)]), nil
			}
			return "", nil
		default:
			return nil, nil
		}
	case "call":
		args := make([]any, len(expr.Args))
		for i, a := range expr.Args {
			v, err := evalExpr(ctx, sess, g, funcs, enums, a, env, futures, depth+1)
			if err != nil {
				return nil, err
			}
			args[i] = v
		}
		if expr.Name == "" && expr.Cond != nil {
			calleeVal, err := evalExpr(ctx, sess, g, funcs, enums, *expr.Cond, env, futures, depth+1)
			if err != nil {
				return nil, err
			}
			cl, ok := calleeVal.(*Closure)
			if !ok {
				return nil, fmt.Errorf("cannot call non-function value %T", calleeVal)
			}
			return callClosure(ctx, sess, g, funcs, enums, cl, args, depth+1)
		}
		if clVal, ok := env[expr.Name]; ok {
			if cl, isCl := clVal.(*Closure); isCl {
				return callClosure(ctx, sess, g, funcs, enums, cl, args, depth+1)
			}
		}
		if sess != nil && g != nil {
			if out, handled, err := sess.tryNestedEffectCall(ctx, *g, expr.Name, args, env, futures); handled {
				return out, err
			}
		}
		return callPureOrBuiltinWithCtx(ctx, sess, g, funcs, enums, expr.Name, args, depth+1)
	case "if":
		cond, err := evalExpr(ctx, sess, g, funcs, enums, *expr.Cond, env, futures, depth)
		if err != nil {
			return nil, err
		}
		branch := expr.Else
		if asBool(cond) {
			branch = expr.Then
		}
		local := cloneMap(env)
		last, sig, err := execStmts(ctx, sess, g, funcs, enums, branch, local, futures, depth)
		mergeAssigned(env, local, branch, nil)
		if err != nil {
			return nil, err
		}
		if sig != sigNone {
			return nil, controlErr{sig: sig, val: last}
		}
		return last, nil
	case "match":
		subj, err := evalExpr(ctx, sess, g, funcs, enums, *expr.Cond, env, futures, depth)
		if err != nil {
			return nil, err
		}
		for _, arm := range expr.Arms {
			matched, binds := matchPattern(arm, subj)
			if !matched {
				continue
			}
			local := cloneMap(env)
			for k, v := range binds {
				local[k] = v
			}
			if arm.Guard != nil {
				gv, err := evalExpr(ctx, sess, g, funcs, enums, *arm.Guard, local, futures, depth+1)
				if err != nil {
					return nil, err
				}
				if !asBool(gv) {
					continue
				}
			}
			if len(arm.Stmts) > 0 {
				val, sig, err := execStmts(ctx, sess, g, funcs, enums, arm.Stmts, local, futures, depth)
				mergeAssigned(env, local, arm.Stmts, binds)
				if err != nil {
					return nil, err
				}
				if sig != sigNone {
					return nil, controlErr{sig: sig, val: val}
				}
				return val, nil
			}
			return evalExpr(ctx, sess, g, funcs, enums, arm.Body, local, futures, depth)
		}
		return nil, nil
	default:
		return nil, nil
	}
}

func matchPattern(arm ir.IRMatchArm, subj any) (bool, map[string]any) {
	if arm.Pattern == "_" {
		return true, nil
	}
	if ev, ok := subj.(EnumValue); ok {
		if arm.EnumName != "" && arm.EnumName != ev.Enum {
			return false, nil
		}
		if ev.Variant != arm.Pattern {
			return false, nil
		}
		binds := make(map[string]any)
		names := arm.Binds
		if len(names) == 0 && arm.Bind != "" {
			names = []string{arm.Bind}
		}
		for i, bname := range names {
			if i < len(ev.Args) {
				binds[bname] = ev.Args[i]
			}
		}
		return true, binds
	}
	if arm.LitKind == "int" {
		iv, ok := asInt64(subj)
		if !ok {
			return false, nil
		}
		patInt, err := strconv.ParseInt(arm.Pattern, 10, 64)
		return err == nil && iv == patInt, nil
	}
	if arm.LitKind == "bool" {
		return asBool(subj) == (arm.Pattern == "true"), nil
	}
	if arm.LitKind == "" && arm.EnumName == "" && len(arm.Binds) == 0 && arm.Pattern != "" {
		return true, map[string]any{arm.Pattern: subj}
	}
	return asString(subj) == arm.Pattern, nil
}

type stmtSignal int

const (
	sigNone stmtSignal = iota
	sigReturn
	sigBreak
	sigContinue
)

type controlErr struct {
	sig stmtSignal
	val any
}

func (c controlErr) Error() string { return "control flow signal" }

func cloneAndIndexSet(colVal, idxVal, newVal any) (any, error) {
	switch c := colVal.(type) {
	case []any:
		cloned := append([]any(nil), c...)
		if err := applyIndexSetInPlace(cloned, idxVal, newVal); err != nil {
			return nil, err
		}
		return cloned, nil
	case map[string]any:
		cloned := make(map[string]any, len(c)+1)
		for k, v := range c {
			cloned[k] = v
		}
		if err := applyIndexSetInPlace(cloned, idxVal, newVal); err != nil {
			return nil, err
		}
		return cloned, nil
	default:
		return nil, fmt.Errorf("cannot index-assign value of type %T", colVal)
	}
}

func cloneAndFieldSet(target any, field string, newVal any) (any, error) {
	m, ok := target.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("cannot assign field %q on value of type %T", field, target)
	}
	cloned := make(map[string]any, len(m)+1)
	for k, v := range m {
		cloned[k] = v
	}
	cloned[field] = newVal
	return cloned, nil
}

func applyFieldSetInPlace(target any, field string, newVal any) error {
	m, ok := target.(map[string]any)
	if !ok {
		return fmt.Errorf("cannot assign field %q on value of type %T", field, target)
	}
	m[field] = newVal
	return nil
}

func applyIndexSetInPlace(colVal, idxVal, newVal any) error {
	switch c := colVal.(type) {
	case []any:
		idx, ok := asInt64(idxVal)
		if !ok {
			return errors.New("list index assignment requires Int index")
		}
		if int(idx) < 0 || int(idx) >= len(c) {
			return fmt.Errorf("list index %d out of bounds (len=%d)", idx, len(c))
		}
		c[int(idx)] = newVal
		return nil
	case map[string]any:
		c[asString(idxVal)] = newVal
		return nil
	default:
		return fmt.Errorf("cannot index-assign value of type %T", colVal)
	}
}

func mergeAssigned(outer, inner map[string]any, stmts []ir.IRStmt, shadowed map[string]any) {
	redeclared := make(map[string]bool, len(shadowed))
	for k := range shadowed {
		redeclared[k] = true
	}
	for _, st := range stmts {
		if st.Kind == "let" && st.Name != "" {
			redeclared[st.Name] = true
		}
	}
	for k := range outer {
		if !redeclared[k] {
			outer[k] = inner[k]
		}
	}
}

func execStmts(ctx context.Context, sess *runSession, g *ir.IRGraph, funcs map[string]ir.IRFunction, enums map[string]ir.IREnum, stmts []ir.IRStmt, local map[string]any, futures map[string]any, depth int) (any, stmtSignal, error) {
	var last any
	for _, st := range stmts {
		switch st.Kind {
		case "let":
			v, err := evalExpr(ctx, sess, g, funcs, enums, *st.Expr, local, futures, depth+1)
			if err != nil {
				var ce controlErr
				if errors.As(err, &ce) {
					return ce.val, ce.sig, nil
				}
				return nil, sigNone, err
			}
			local[st.Name] = v
			last = v
		case "assign":
			v, err := evalExpr(ctx, sess, g, funcs, enums, *st.Expr, local, futures, depth+1)
			if err != nil {
				var ce controlErr
				if errors.As(err, &ce) {
					return ce.val, ce.sig, nil
				}
				return nil, sigNone, err
			}
			local[st.Name] = v
			last = v
		case "index_assign":
			if len(st.Args) < 3 {
				return nil, sigNone, errors.New("index_assign expects (target, index, value)")
			}
			colVal, err := evalExpr(ctx, sess, g, funcs, enums, st.Args[0], local, futures, depth+1)
			if err != nil {
				var ce controlErr
				if errors.As(err, &ce) {
					return ce.val, ce.sig, nil
				}
				return nil, sigNone, err
			}
			idxVal, err := evalExpr(ctx, sess, g, funcs, enums, st.Args[1], local, futures, depth+1)
			if err != nil {
				var ce controlErr
				if errors.As(err, &ce) {
					return ce.val, ce.sig, nil
				}
				return nil, sigNone, err
			}
			newVal, err := evalExpr(ctx, sess, g, funcs, enums, st.Args[2], local, futures, depth+1)
			if err != nil {
				var ce controlErr
				if errors.As(err, &ce) {
					return ce.val, ce.sig, nil
				}
				return nil, sigNone, err
			}
			if err := applyIndexSetInPlace(colVal, idxVal, newVal); err != nil {
				return nil, sigNone, err
			}
			last = newVal
		case "field_assign":
			if len(st.Args) < 2 {
				return nil, sigNone, errors.New("field_assign expects (target, value)")
			}
			objVal, err := evalExpr(ctx, sess, g, funcs, enums, st.Args[0], local, futures, depth+1)
			if err != nil {
				var ce controlErr
				if errors.As(err, &ce) {
					return ce.val, ce.sig, nil
				}
				return nil, sigNone, err
			}
			newVal, err := evalExpr(ctx, sess, g, funcs, enums, st.Args[1], local, futures, depth+1)
			if err != nil {
				var ce controlErr
				if errors.As(err, &ce) {
					return ce.val, ce.sig, nil
				}
				return nil, sigNone, err
			}
			if err := applyFieldSetInPlace(objVal, st.IndexName, newVal); err != nil {
				return nil, sigNone, err
			}
			last = newVal
		case "for":
			iterVal, err := evalExpr(ctx, sess, g, funcs, enums, *st.Expr, local, futures, depth+1)
			if err != nil {
				var ce controlErr
				if errors.As(err, &ce) {
					return ce.val, ce.sig, nil
				}
				return nil, sigNone, err
			}
			items := toSlice(iterVal)
			if len(items) > 100000 {
				return nil, sigNone, fmt.Errorf("bounded loop limit exceeded (%d items)", len(items))
			}
			for i, item := range items {
				if st.IndexName != "" {
					local[st.IndexName] = int64(i)
				}
				local[st.Name] = item
				val, sig, err := execStmts(ctx, sess, g, funcs, enums, st.Body, local, futures, depth+1)
				if err != nil {
					var ce controlErr
					if errors.As(err, &ce) {
						val, sig, err = ce.val, ce.sig, nil
					} else {
						return nil, sigNone, err
					}
				}
				last = val
				if sig == sigReturn {
					return val, sigReturn, nil
				}
				if sig == sigBreak {
					break
				}
			}
		case "while":
			const maxWhileSteps = 100000
			steps := 0
			for {
				condVal, err := evalExpr(ctx, sess, g, funcs, enums, *st.Expr, local, futures, depth+1)
				if err != nil {
					var ce controlErr
					if errors.As(err, &ce) {
						return ce.val, ce.sig, nil
					}
					return nil, sigNone, err
				}
				if !asBool(condVal) {
					break
				}
				steps++
				if steps > maxWhileSteps {
					return nil, sigNone, fmt.Errorf("while loop iteration limit exceeded (%d steps)", maxWhileSteps)
				}
				val, sig, err := execStmts(ctx, sess, g, funcs, enums, st.Body, local, futures, depth+1)
				if err != nil {
					var ce controlErr
					if errors.As(err, &ce) {
						val, sig, err = ce.val, ce.sig, nil
					} else {
						return nil, sigNone, err
					}
				}
				last = val
				if sig == sigReturn {
					return val, sigReturn, nil
				}
				if sig == sigBreak {
					break
				}
			}
		case "break":
			return nil, sigBreak, nil
		case "continue":
			return nil, sigContinue, nil
		case "return":
			if st.Expr != nil {
				v, err := evalExpr(ctx, sess, g, funcs, enums, *st.Expr, local, futures, depth+1)
				if err != nil {
					var ce controlErr
					if errors.As(err, &ce) {
						return ce.val, ce.sig, nil
					}
					return nil, sigNone, err
				}
				return v, sigReturn, nil
			}
			return nil, sigReturn, nil
		case "require_approval":
			if sess != nil {
				if err := sess.checkApproval(st.Target, st.Reason); err != nil {
					_, _, _ = sess.recorder.Record(blackbox.EventInput{
						Type:   "approval.denied",
						Status: "denied",
						Name:   st.Target,
						Attrs:  map[string]any{"reason": st.Reason},
					})
					return nil, sigNone, err
				}
				sess.mu.Lock()
				sess.approved[st.Target] = true
				sess.mu.Unlock()
				_, _, _ = sess.recorder.Record(blackbox.EventInput{
					Type:   "approval.granted",
					Status: "ok",
					Name:   st.Target,
					Attrs:  map[string]any{"reason": st.Reason},
				})
			}
			last = true
		case "expr":
			if st.Expr != nil {
				v, err := evalExpr(ctx, sess, g, funcs, enums, *st.Expr, local, futures, depth+1)
				if err != nil {
					var ce controlErr
					if errors.As(err, &ce) {
						return ce.val, ce.sig, nil
					}
					return nil, sigNone, err
				}
				last = v
			}
		}
	}
	return last, sigNone, nil
}

func callClosure(ctx context.Context, sess *runSession, g *ir.IRGraph, funcs map[string]ir.IRFunction, enums map[string]ir.IREnum, cl *Closure, args []any, depth int) (any, error) {
	if depth > 2048 {
		return nil, errors.New("closure recursion limit exceeded")
	}
	local := cloneMap(cl.Env)
	for i, p := range cl.Params {
		if i < len(args) {
			local[p.Name] = args[i]
		}
	}
	val, sig, err := execStmts(ctx, sess, g, funcs, enums, cl.Body, local, nil, depth+1)
	if err != nil {
		var ce controlErr
		if errors.As(err, &ce) && ce.sig == sigReturn {
			return ce.val, nil
		}
		return nil, err
	}
	_ = sig
	return val, nil
}

func evalPureFunction(funcs map[string]ir.IRFunction, enums map[string]ir.IREnum, fn ir.IRFunction, args []any, depth int) (any, error) {
	if depth > 2048 {
		return nil, errors.New("pure function call depth exceeded")
	}
	local := make(map[string]any, len(fn.Params))
	for i, p := range fn.Params {
		if i < len(args) {
			local[p.Name] = args[i]
		}
	}
	val, _, err := execStmts(context.Background(), nil, nil, funcs, enums, fn.Body, local, nil, depth+1)
	if err != nil {
		var ce controlErr
		if errors.As(err, &ce) && ce.sig == sigReturn {
			return ce.val, nil
		}
		return nil, err
	}
	return val, nil
}

func callPureOrBuiltin(funcs map[string]ir.IRFunction, enums map[string]ir.IREnum, name string, args []any, depth int) (any, error) {
	return callPureOrBuiltinWithCtx(context.Background(), nil, nil, funcs, enums, name, args, depth)
}

func callPureOrBuiltinWithCtx(ctx context.Context, sess *runSession, g *ir.IRGraph, funcs map[string]ir.IRFunction, enums map[string]ir.IREnum, name string, args []any, depth int) (any, error) {
	if dot := strings.LastIndexByte(name, '.'); dot > 0 && (enums != nil || name[:dot] == "Option" || name[:dot] == "Result") {
		enumName, variant := name[:dot], name[dot+1:]
		if _, ok := enums[enumName]; ok || enumName == "Option" || enumName == "Result" {
			return EnumValue{Enum: enumName, Variant: variant, Args: append([]any(nil), args...)}, nil
		}
	}

	switch name {
	case "len", "str_len":
		if len(args) == 0 || args[0] == nil {
			return int64(0), nil
		}
		switch v := args[0].(type) {
		case string:
			return int64(len(v)), nil
		case []any:
			return int64(len(v)), nil
		case []string:
			return int64(len(v)), nil
		case map[string]any:
			return int64(len(v)), nil
		}
		return int64(0), nil
	case "str", "to_str":
		if len(args) == 0 {
			return "", nil
		}
		return asString(args[0]), nil
	case "int":
		if len(args) == 0 {
			return int64(0), nil
		}
		if iv, ok := asInt64(args[0]); ok {
			return iv, nil
		}
		iv, _ := strconv.ParseInt(asString(args[0]), 10, 64)
		return iv, nil
	case "float":
		if len(args) == 0 {
			return 0.0, nil
		}
		return asFloat64(args[0]), nil
	case "join":
		if len(args) < 2 {
			return "", nil
		}
		sep := asString(args[1])
		items := toSlice(args[0])
		parts := make([]string, len(items))
		for i, x := range items {
			parts[i] = asString(x)
		}
		return strings.Join(parts, sep), nil
	case "split":
		if len(args) < 2 {
			return []any{}, nil
		}
		parts := strings.Split(asString(args[0]), asString(args[1]))
		out := make([]any, len(parts))
		for i, p := range parts {
			out[i] = p
		}
		return out, nil
	case "trim":
		if len(args) == 0 {
			return "", nil
		}
		return strings.TrimSpace(asString(args[0])), nil
	case "replace":
		if len(args) < 3 {
			return asString(firstOrNil(args)), nil
		}
		return strings.ReplaceAll(asString(args[0]), asString(args[1]), asString(args[2])), nil
	case "lower":
		return strings.ToLower(asString(firstOrNil(args))), nil
	case "upper":
		return strings.ToUpper(asString(firstOrNil(args))), nil
	case "starts_with":
		if len(args) < 2 {
			return false, nil
		}
		return strings.HasPrefix(asString(args[0]), asString(args[1])), nil
	case "ends_with":
		if len(args) < 2 {
			return false, nil
		}
		return strings.HasSuffix(asString(args[0]), asString(args[1])), nil
	case "contains", "contains_str":
		if len(args) < 2 {
			return false, nil
		}
		if arr, ok := args[0].([]any); ok {
			needleCanon, _ := blackbox.CanonicalString(args[1])
			for _, x := range arr {
				xCanon, _ := blackbox.CanonicalString(x)
				if xCanon == needleCanon {
					return true, nil
				}
			}
			return false, nil
		}
		if mp, ok := args[0].(map[string]any); ok {
			_, exists := mp[asString(args[1])]
			return exists, nil
		}
		return strings.Contains(asString(args[0]), asString(args[1])), nil
	case "keys":
		if len(args) == 0 {
			return []any{}, nil
		}
		if m, ok := args[0].(map[string]any); ok {
			ks := make([]string, 0, len(m))
			for k := range m {
				ks = append(ks, k)
			}
			sort.Strings(ks)
			out := make([]any, len(ks))
			for i, k := range ks {
				out[i] = k
			}
			return out, nil
		}
		return []any{}, nil
	case "values":
		if len(args) == 0 {
			return []any{}, nil
		}
		if m, ok := args[0].(map[string]any); ok {
			ks := make([]string, 0, len(m))
			for k := range m {
				ks = append(ks, k)
			}
			sort.Strings(ks)
			out := make([]any, len(ks))
			for i, k := range ks {
				out[i] = m[k]
			}
			return out, nil
		}
		return []any{}, nil
	case "has_key":
		if len(args) < 2 {
			return false, nil
		}
		if m, ok := args[0].(map[string]any); ok {
			_, exists := m[asString(args[1])]
			return exists, nil
		}
		return false, nil
	case "merge":
		out := map[string]any{}
		for _, arg := range args {
			if m, ok := arg.(map[string]any); ok {
				for k, v := range m {
					out[k] = v
				}
			}
		}
		return out, nil
	case "push":
		if len(args) < 2 {
			return args[0], nil
		}
		base := append([]any(nil), toSlice(args[0])...)
		return append(base, args[1]), nil
	case "concat":
		if len(args) < 2 {
			return firstOrNil(args), nil
		}
		if _, isStr := args[0].(string); isStr {
			return asString(args[0]) + asString(args[1]), nil
		}
		out := append([]any(nil), toSlice(args[0])...)
		out = append(out, toSlice(args[1])...)
		return out, nil
	case "slice":
		if len(args) < 3 {
			return firstOrNil(args), nil
		}
		sIdx, _ := asInt64(args[1])
		eIdx, _ := asInt64(args[2])
		if s, ok := args[0].(string); ok {
			r := []rune(s)
			lo, hi := clampSlice(int(sIdx), int(eIdx), len(r))
			return string(r[lo:hi]), nil
		}
		items := toSlice(args[0])
		lo, hi := clampSlice(int(sIdx), int(eIdx), len(items))
		return append([]any(nil), items[lo:hi]...), nil
	case "range":
		if len(args) == 0 {
			return []any{}, nil
		}
		var start, end int64
		if len(args) == 1 {
			end, _ = asInt64(args[0])
		} else {
			start, _ = asInt64(args[0])
			end, _ = asInt64(args[1])
		}
		if end-start > 10000 {
			return nil, errors.New("range size exceeds 10000 bound")
		}
		var out []any
		for i := start; i < end; i++ {
			out = append(out, i)
		}
		return out, nil
	case "reverse":
		items := append([]any(nil), toSlice(firstOrNil(args))...)
		for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
			items[i], items[j] = items[j], items[i]
		}
		return items, nil
	case "sort":
		items := append([]any(nil), toSlice(firstOrNil(args))...)
		sort.Slice(items, func(i, j int) bool {
			return asString(items[i]) < asString(items[j])
		})
		return items, nil
	case "sum":
		items := toSlice(firstOrNil(args))
		var total int64
		for _, x := range items {
			if iv, ok := asInt64(x); ok {
				total += iv
			}
		}
		return total, nil
	case "min":
		items := toSlice(firstOrNil(args))
		if len(items) == 0 {
			return int64(0), nil
		}
		best := asFloat64(items[0])
		res := items[0]
		for _, x := range items[1:] {
			if f := asFloat64(x); f < best {
				best = f
				res = x
			}
		}
		return res, nil
	case "max":
		items := toSlice(firstOrNil(args))
		if len(items) == 0 {
			return int64(0), nil
		}
		best := asFloat64(items[0])
		res := items[0]
		for _, x := range items[1:] {
			if f := asFloat64(x); f > best {
				best = f
				res = x
			}
		}
		return res, nil
	case "unique":
		items := toSlice(firstOrNil(args))
		seen := map[string]bool{}
		var out []any
		for _, x := range items {
			k := asString(x)
			if !seen[k] {
				seen[k] = true
				out = append(out, x)
			}
		}
		return out, nil
	case "sha256":
		sum := sha256.Sum256([]byte(asString(firstOrNil(args))))
		return hex.EncodeToString(sum[:]), nil
	case "json_encode", "json_encode_value":
		if len(args) == 0 {
			return "null", nil
		}
		raw, err := blackbox.CanonicalString(args[0])
		return raw, err
	case "json_decode":
		if len(args) == 0 {
			return nil, nil
		}
		var out any
		dec := json.NewDecoder(bytes.NewBufferString(asString(args[0])))
		dec.UseNumber()
		err := dec.Decode(&out)
		return out, err
	case "map":
		if len(args) < 2 {
			return nil, errors.New("map expects (list, fn)")
		}
		cl, ok := args[1].(*Closure)
		if !ok {
			return nil, errors.New("map second argument must be a function")
		}
		items := toSlice(args[0])
		out := make([]any, len(items))
		for i, it := range items {
			v, err := callClosure(ctx, sess, g, funcs, enums, cl, []any{it}, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	case "filter":
		if len(args) < 2 {
			return nil, errors.New("filter expects (list, predicate)")
		}
		cl, ok := args[1].(*Closure)
		if !ok {
			return nil, errors.New("filter second argument must be a function")
		}
		var out []any
		for _, it := range toSlice(args[0]) {
			v, err := callClosure(ctx, sess, g, funcs, enums, cl, []any{it}, depth+1)
			if err != nil {
				return nil, err
			}
			if asBool(v) {
				out = append(out, it)
			}
		}
		return out, nil
	case "fold":
		if len(args) < 3 {
			return nil, errors.New("fold expects (list, init, reducer)")
		}
		cl, ok := args[2].(*Closure)
		if !ok {
			return nil, errors.New("fold third argument must be a function")
		}
		acc := args[1]
		for _, it := range toSlice(args[0]) {
			var err error
			acc, err = callClosure(ctx, sess, g, funcs, enums, cl, []any{acc, it}, depth+1)
			if err != nil {
				return nil, err
			}
		}
		return acc, nil
	case "any":
		if len(args) < 2 {
			return false, nil
		}
		cl, ok := args[1].(*Closure)
		if !ok {
			return false, errors.New("any second argument must be a function")
		}
		for _, it := range toSlice(args[0]) {
			v, err := callClosure(ctx, sess, g, funcs, enums, cl, []any{it}, depth+1)
			if err != nil {
				return false, err
			}
			if asBool(v) {
				return true, nil
			}
		}
		return false, nil
	case "all":
		if len(args) < 2 {
			return true, nil
		}
		cl, ok := args[1].(*Closure)
		if !ok {
			return false, errors.New("all second argument must be a function")
		}
		for _, it := range toSlice(args[0]) {
			v, err := callClosure(ctx, sess, g, funcs, enums, cl, []any{it}, depth+1)
			if err != nil {
				return false, err
			}
			if !asBool(v) {
				return false, nil
			}
		}
		return true, nil
	case "assert":
		if len(args) == 0 || !asBool(args[0]) {
			msg := "assertion failed"
			if len(args) > 1 {
				msg = asString(args[1])
			}
			return nil, errors.New(msg)
		}
		return nil, nil
	case "assert_eq":
		if len(args) < 2 {
			return nil, errors.New("assert_eq expects 2 arguments")
		}
		leftJSON, _ := blackbox.CanonicalString(args[0])
		rightJSON, _ := blackbox.CanonicalString(args[1])
		if leftJSON != rightJSON {
			return nil, fmt.Errorf("assertion failed: got %s, want %s", leftJSON, rightJSON)
		}
		return nil, nil
	}

	if fn, ok := funcs[name]; ok {
		return evalPureFunction(funcs, enums, fn, args, depth+1)
	}
	if dot := strings.LastIndexByte(name, '.'); dot > 0 {
		shortName := name[dot+1:]
		if fn, ok := funcs[shortName]; ok {
			return evalPureFunction(funcs, enums, fn, args, depth+1)
		}
	}
	return nil, fmt.Errorf("unknown pure function %q", name)
}

func evalBinary(op string, l, r any) (any, error) {
	switch op {
	case "+":
		if _, isStr := l.(string); isStr {
			return asString(l) + asString(r), nil
		}
		if _, isStr := r.(string); isStr {
			return asString(l) + asString(r), nil
		}
		if li, lok := asInt64(l); lok {
			if ri, rok := asInt64(r); rok {
				return li + ri, nil
			}
		}
		res := asFloat64(l) + asFloat64(r)
		if math.IsNaN(res) || math.IsInf(res, 0) {
			return nil, errors.New("non-finite float result")
		}
		return res, nil
	case "-":
		if li, lok := asInt64(l); lok {
			if ri, rok := asInt64(r); rok {
				return li - ri, nil
			}
		}
		return asFloat64(l) - asFloat64(r), nil
	case "*":
		if li, lok := asInt64(l); lok {
			if ri, rok := asInt64(r); rok {
				return li * ri, nil
			}
		}
		return asFloat64(l) * asFloat64(r), nil
	case "/":
		if li, lok := asInt64(l); lok {
			if ri, rok := asInt64(r); rok {
				if ri == 0 {
					return nil, errors.New("integer division by zero")
				}
				return li / ri, nil
			}
		}
		rf := asFloat64(r)
		if rf == 0 {
			return nil, errors.New("float division by zero")
		}
		return asFloat64(l) / rf, nil
	case "%":
		li, lok := asInt64(l)
		ri, rok := asInt64(r)
		if !lok || !rok {
			return nil, errors.New("modulo requires Int operands")
		}
		if ri == 0 {
			return nil, errors.New("integer modulo by zero")
		}
		return li % ri, nil
	case "==":
		lj, _ := blackbox.CanonicalString(l)
		rj, _ := blackbox.CanonicalString(r)
		return lj == rj, nil
	case "!=":
		lj, _ := blackbox.CanonicalString(l)
		rj, _ := blackbox.CanonicalString(r)
		return lj != rj, nil
	case "<":
		if ls, ok := l.(string); ok {
			if rs, ok2 := r.(string); ok2 {
				return ls < rs, nil
			}
		}
		if li, lok := asInt64(l); lok {
			if ri, rok := asInt64(r); rok {
				return li < ri, nil
			}
		}
		return asFloat64(l) < asFloat64(r), nil
	case "<=":
		if ls, ok := l.(string); ok {
			if rs, ok2 := r.(string); ok2 {
				return ls <= rs, nil
			}
		}
		if li, lok := asInt64(l); lok {
			if ri, rok := asInt64(r); rok {
				return li <= ri, nil
			}
		}
		return asFloat64(l) <= asFloat64(r), nil
	case ">":
		if ls, ok := l.(string); ok {
			if rs, ok2 := r.(string); ok2 {
				return ls > rs, nil
			}
		}
		if li, lok := asInt64(l); lok {
			if ri, rok := asInt64(r); rok {
				return li > ri, nil
			}
		}
		return asFloat64(l) > asFloat64(r), nil
	case ">=":
		if ls, ok := l.(string); ok {
			if rs, ok2 := r.(string); ok2 {
				return ls >= rs, nil
			}
		}
		if li, lok := asInt64(l); lok {
			if ri, rok := asInt64(r); rok {
				return li >= ri, nil
			}
		}
		return asFloat64(l) >= asFloat64(r), nil
	case "&&", "and":
		return asBool(l) && asBool(r), nil
	case "||", "or":
		return asBool(l) || asBool(r), nil
	default:
		return nil, nil
	}
}

func lookupField(val any, field string) any {
	if m, ok := val.(map[string]any); ok {
		return m[field]
	}
	return nil
}

func toSlice(v any) []any {
	switch x := v.(type) {
	case nil:
		return nil
	case []any:
		return x
	case []string:
		out := make([]any, len(x))
		for i, s := range x {
			out[i] = s
		}
		return out
	default:
		return nil
	}
}

func clampSlice(lo, hi, n int) (int, int) {
	if lo < 0 {
		lo = 0
	}
	if hi > n {
		hi = n
	}
	if lo > hi {
		lo = hi
	}
	return lo, hi
}

func firstOrNil(args []any) any {
	if len(args) == 0 {
		return nil
	}
	return args[0]
}

func asString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	case json.Number:
		return x.String()
	case EnumValue:
		return x.String()
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

func asBool(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0
	case string:
		return x != ""
	case []any:
		return len(x) > 0
	default:
		return true
	}
}

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case float64:
		if math.Trunc(x) == x {
			return int64(x), true
		}
		return 0, false
	case json.Number:
		iv, err := x.Int64()
		return iv, err == nil
	default:
		return 0, false
	}
}

func asFloat64(v any) float64 {
	switch x := v.(type) {
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case float64:
		return x
	case json.Number:
		f, _ := x.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(x, 64)
		return f
	default:
		return 0
	}
}
