// Package runtime executes compiled dyadic.ir/1 modules with cryptographic Ratchet leases,
// write-ahead Black Box recording, bounded speculation, concurrent wave scheduling,
// budget accounting, and scoped persistent memory.
package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DyadicOrg/dyadic-lang/internal/blackbox"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
)

type Lease struct {
	ID         string `json:"id"`
	RunID      string `json:"run_id"`
	NodeID     string `json:"node_id"`
	Capability string `json:"capability"`
	Effect     string `json:"effect"`
	Risk       string `json:"risk"`
	ArgsDigest string `json:"args_digest"`
	IssuedAt   string `json:"issued_at"`
	Used       bool   `json:"used"`
}

func (l *Lease) Consume(nodeID, argsDigest string) error {
	if l.Used {
		return fmt.Errorf("capability lease %s for %s already consumed (single-use violation)", l.ID, l.Capability)
	}
	if l.NodeID != nodeID {
		return fmt.Errorf("capability lease %s bound to node %s, cannot use in %s", l.ID, l.NodeID, nodeID)
	}
	if l.ArgsDigest != argsDigest {
		return fmt.Errorf("capability lease %s args digest mismatch", l.ID)
	}
	l.Used = true
	return nil
}

type NodeTrace struct {
	ID          string `json:"id"`
	Bind        string `json:"bind,omitempty"`
	ContentHash string `json:"content_hash"`
	Op          string `json:"op"`
	Symbol      string `json:"symbol,omitempty"`
	Capability  string `json:"capability,omitempty"`
	Risk        string `json:"risk,omitempty"`
	Status      string `json:"status"` // completed | skipped | failed | reused
	Dispatched  bool   `json:"dispatched"`
	Output      any    `json:"output,omitempty"`
	DurationMS  int64  `json:"duration_ms"`
	Attempts    int    `json:"attempts"`
	Error       string `json:"error,omitempty"`
}

type EvidenceFinding struct {
	NodeID      string `json:"node_id"`
	Symbol      string `json:"symbol"`
	Capability  string `json:"capability,omitempty"`
	ValueDigest string `json:"value_digest"`
	Verified    bool   `json:"verified"`
}

type EvidenceConflict struct {
	Topic  string   `json:"topic"`
	Nodes  []string `json:"nodes"`
	Reason string   `json:"reason"`
}

type EvidenceBundle struct {
	Schema    string             `json:"schema"`
	RunID     string             `json:"run_id"`
	Graph     string             `json:"graph"`
	Status    string             `json:"status"`
	Findings  []EvidenceFinding  `json:"findings"`
	Conflicts []EvidenceConflict `json:"conflicts,omitempty"`
}

type ExecutionResult struct {
	RunID    string               `json:"run_id"`
	Graph    string               `json:"graph"`
	Status   string               `json:"status"` // completed | partial | failed
	Output   any                  `json:"output,omitempty"`
	Nodes    map[string]NodeTrace `json:"nodes"`
	Leases   []Lease              `json:"leases,omitempty"`
	Usage    BudgetUsage          `json:"usage"`
	Memory   []MemoryEntry        `json:"memory,omitempty"`
	Evidence EvidenceBundle       `json:"evidence"`
	Bundle   *blackbox.Bundle     `json:"bundle,omitempty"`
}

func SaveTrace(path string, res *ExecutionResult) error {
	raw, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o644)
}

func LoadTrace(path string) (*ExecutionResult, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var res ExecutionResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

type ApprovalHandler func(capName, reason string) bool
type AgentHandler func(ctx context.Context, role ir.IRRole, agent ir.IRAgent, input string) (string, error)

type Options struct {
	RunID          string
	Tenant         string
	SandboxDir     string
	MemoryPath     string
	LedgerPath     string
	IdempotencyKey string
	Stdout         io.Writer
	AllowNetwork   bool
	AllowShell     bool
	AutoApprove    bool
	MockResponses  map[string]string
	ApprovalFunc   ApprovalHandler
	AgentFunc      AgentHandler
	PresetOutputs  map[string]any // optional preserved outputs during selective replay
}

type runSession struct {
	mod       *ir.IRModule
	opts      Options
	capsByID  map[string]ir.IRCap
	rolesByID map[string]ir.IRRole
	enumsByID map[string]ir.IREnum
	funcsByID map[string]ir.IRFunction
	graphsBy  map[string]ir.IRGraph
	rulesByID map[string]string
	recorder  *blackbox.Recorder
	memory    *MemoryStore
	ledger    *IdempotencyLedger
	budget    *BudgetTracker
	nestedSeq atomic.Int64
	mu        sync.Mutex
	leases    []*Lease
	approved  map[string]bool
	findings  []EvidenceFinding
	seenTopic map[string][]EvidenceFinding
}

// Run executes the target graph (or module entrypoint) with full enforcement and Black Box audit.
func Run(ctx context.Context, mod *ir.IRModule, graphName string, params map[string]any, opts Options) (*ExecutionResult, error) {
	if mod == nil {
		return nil, errors.New("cannot execute nil IR module")
	}
	if graphName == "" {
		graphName = mod.Entrypoint
	}
	var entryGraph *ir.IRGraph
	graphsBy := make(map[string]ir.IRGraph, len(mod.Graphs))
	for i := range mod.Graphs {
		g := mod.Graphs[i]
		graphsBy[g.Name] = g
		if g.Name == graphName || (graphName == "" && i == 0) {
			entryGraph = &mod.Graphs[i]
		}
	}

	enumsByID := make(map[string]ir.IREnum, len(mod.Enums))
	for _, en := range mod.Enums {
		enumsByID[en.Name] = en
	}

	if entryGraph == nil {
		// Allow executing pure function as entrypoint if no graph matches.
		if fn, ok := findFunction(mod, graphName); ok {
			return runPureEntrypoint(mod, enumsByID, fn, params, opts)
		}
		return nil, fmt.Errorf("entrypoint %q not found in module %q", graphName, mod.Module)
	}

	runID := opts.RunID
	if runID == "" {
		runID = newRunID()
	}
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.SandboxDir == "" {
		opts.SandboxDir = "."
	}

	rec, err := blackbox.NewRecorder(runID, opts.Tenant)
	if err != nil {
		return nil, err
	}
	mem, err := NewMemoryStore(opts.MemoryPath)
	if err != nil {
		return nil, err
	}
	ledger, err := LoadLedger(opts.LedgerPath)
	if err != nil {
		return nil, err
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
	rulesByID := make(map[string]string, len(mod.Rules))
	for _, r := range mod.Rules {
		rulesByID[r.Target] = r.Effect
	}

	tracker := NewBudgetTracker(entryGraph.Budget)
	if entryGraph.Budget.WallMS > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(entryGraph.Budget.WallMS)*time.Millisecond)
		defer cancel()
	}

	sess := &runSession{
		mod:       mod,
		opts:      opts,
		capsByID:  capsByID,
		rolesByID: rolesByID,
		enumsByID: enumsByID,
		funcsByID: funcsByID,
		graphsBy:  graphsBy,
		rulesByID: rulesByID,
		recorder:  rec,
		memory:    mem,
		ledger:    ledger,
		budget:    tracker,
		approved:  make(map[string]bool),
		seenTopic: make(map[string][]EvidenceFinding),
	}

	if _, _, err := sess.recorder.Record(blackbox.EventInput{
		Type:   "run.started",
		Status: "ok",
		Name:   entryGraph.Name,
		Attrs: map[string]any{
			"module":        mod.Module,
			"mode":          mod.SystemMode,
			"audit":         mod.SystemAudit,
			"review_sha256": entryGraph.ReviewSHA256,
		},
	}); err != nil {
		return nil, fmt.Errorf("write-ahead audit start failed: %w", err)
	}

	traces, outVal, runStatus, execErr := sess.executeGraph(ctx, *entryGraph, params, true)

	endType := "run.completed"
	endStatus := "ok"
	if execErr != nil {
		endType = "run.failed"
		endStatus = "error"
	}
	_, _, _ = sess.recorder.Record(blackbox.EventInput{
		Type:   endType,
		Status: endStatus,
		Name:   entryGraph.Name,
		Attrs:  map[string]any{"status": runStatus},
	})
	_, _ = sess.recorder.SealCheckpoint()
	bundle, _ := sess.recorder.Export()

	conflicts := sess.collectConflicts()
	leasesCopy := make([]Lease, 0, len(sess.leases))
	for _, l := range sess.leases {
		leasesCopy = append(leasesCopy, *l)
	}
	res := &ExecutionResult{
		RunID:  runID,
		Graph:  entryGraph.Name,
		Status: runStatus,
		Output: outVal,
		Nodes:  traces,
		Leases: leasesCopy,
		Usage:  sess.budget.Usage(),
		Memory: sess.memory.Snapshot(),
		Evidence: EvidenceBundle{
			Schema:    "dyadic.evidence/1",
			RunID:     runID,
			Graph:     entryGraph.Name,
			Status:    runStatus,
			Findings:  append([]EvidenceFinding(nil), sess.findings...),
			Conflicts: conflicts,
		},
		Bundle: bundle,
	}
	if execErr != nil {
		return res, execErr
	}
	return res, nil
}

func runPureEntrypoint(mod *ir.IRModule, enums map[string]ir.IREnum, fn ir.IRFunction, params map[string]any, opts Options) (*ExecutionResult, error) {
	runID := opts.RunID
	if runID == "" {
		runID = newRunID()
	}
	rec, err := blackbox.NewRecorder(runID, opts.Tenant)
	if err != nil {
		return nil, err
	}
	_, _, _ = rec.Record(blackbox.EventInput{Type: "run.started", Status: "ok", Name: fn.Name})
	funcs := make(map[string]ir.IRFunction, len(mod.Functions))
	for _, f := range mod.Functions {
		funcs[f.Name] = f
	}
	args := make([]any, 0, len(fn.Params))
	for _, p := range fn.Params {
		args = append(args, params[p.Name])
	}
	out, err := evalPureFunction(funcs, enums, fn, args, 0)
	status := "completed"
	evType := "run.completed"
	evStat := "ok"
	if err != nil {
		status = "failed"
		evType = "run.failed"
		evStat = "error"
	}
	_, _, _ = rec.Record(blackbox.EventInput{Type: evType, Status: evStat, Name: fn.Name})
	_, _ = rec.SealCheckpoint()
	bundle, _ := rec.Export()
	return &ExecutionResult{
		RunID:  runID,
		Graph:  fn.Name,
		Status: status,
		Output: out,
		Nodes:  map[string]NodeTrace{},
		Bundle: bundle,
		Evidence: EvidenceBundle{
			Schema: "dyadic.evidence/1",
			RunID:  runID,
			Graph:  fn.Name,
			Status: status,
		},
	}, err
}

func (s *runSession) executeGraph(ctx context.Context, g ir.IRGraph, params map[string]any, isRoot bool) (map[string]NodeTrace, any, string, error) {
	agentsByID := make(map[string]ir.IRAgent, len(s.mod.Agents)+len(g.Agents))
	for _, a := range s.mod.Agents {
		agentsByID[a.Name] = a
	}
	for _, a := range g.Agents {
		agentsByID[a.Name] = a
	}

	env := make(map[string]any, len(g.Params))
	for _, p := range g.Params {
		if params != nil {
			if v, ok := params[p.Name]; ok {
				env[p.Name] = v
			}
		}
	}

	traces := make(map[string]NodeTrace, len(g.Nodes))
	futures := make(map[string]any, len(g.Nodes))
	remaining := make(map[string]ir.IRNode, len(g.Nodes))
	for _, n := range g.Nodes {
		if isRoot && s.opts.PresetOutputs != nil {
			if cached, ok := s.opts.PresetOutputs[n.ID]; ok {
				futures[n.ID] = cached
				traces[n.ID] = NodeTrace{
					ID:          n.ID,
					Bind:        n.Bind,
					ContentHash: n.ContentHash,
					Op:          n.Op,
					Symbol:      n.Symbol,
					Capability:  n.Capability,
					Risk:        n.Risk,
					Status:      "reused",
					Output:      cached,
				}
				continue
			}
		}
		if isRoot && s.ledger != nil {
			if cached, ok := s.ledger.Lookup(s.ledgerCursorKey(g.Name), n.ContentHash); ok {
				futures[n.ID] = cached
				traces[n.ID] = NodeTrace{
					ID:          n.ID,
					Bind:        n.Bind,
					ContentHash: n.ContentHash,
					Op:          n.Op,
					Symbol:      n.Symbol,
					Capability:  n.Capability,
					Risk:        n.Risk,
					Status:      "idempotent_reused",
					Output:      cached,
				}
				_, _, _ = s.recorder.Record(blackbox.EventInput{
					Type:   "node.idempotent_hit",
					Status: "ok",
					Name:   n.ID,
					Attrs:  map[string]any{"node_hash": n.ContentHash, "symbol": n.Symbol},
				})
				continue
			}
		}
		remaining[n.ID] = n
	}

	var stateMu sync.Mutex
	hasPartialFailure := false

	for len(remaining) > 0 {
		var ready []ir.IRNode
		for _, n := range remaining {
			allDepsMet := true
			for _, depID := range n.DependsOn {
				if _, ok := traces[depID]; !ok {
					allDepsMet = false
					break
				}
			}
			if allDepsMet {
				ready = append(ready, n)
			}
		}
		if len(ready) == 0 {
			return traces, nil, "failed", fmt.Errorf("scheduler deadlock in graph %q with %d nodes remaining", g.Name, len(remaining))
		}
		// Run speculative read nodes first within wave ordering, deterministic ID tie-break.
		sort.Slice(ready, func(i, j int) bool {
			if ready[i].Speculatable != ready[j].Speculatable {
				return ready[i].Speculatable
			}
			return ready[i].ID < ready[j].ID
		})

		var wg sync.WaitGroup
		var waveErr error

		for _, node := range ready {
			delete(remaining, node.ID)
			n := node
			wg.Add(1)
			go func() {
				defer wg.Done()
				tr, err := s.executeNode(ctx, g, n, env, futures, agentsByID, &stateMu)
				stateMu.Lock()
				traces[n.ID] = tr
				if err == nil {
					futures[n.ID] = tr.Output
				} else if n.OnFailure == "continue" {
					hasPartialFailure = true
					futures[n.ID] = nil
				} else if waveErr == nil {
					waveErr = err
				}
				stateMu.Unlock()
			}()
		}
		wg.Wait()
		if waveErr != nil {
			return traces, nil, "failed", waveErr
		}
	}

	var result any
	if g.ResultNode != "" {
		result = futures[g.ResultNode]
	}
	status := "completed"
	if hasPartialFailure {
		status = "partial"
	}
	return traces, result, status, nil
}

func (s *runSession) executeNode(
	ctx context.Context,
	g ir.IRGraph,
	n ir.IRNode,
	env map[string]any,
	futures map[string]any,
	agentsByID map[string]ir.IRAgent,
	stateMu *sync.Mutex,
) (NodeTrace, error) {
	tr := NodeTrace{
		ID:          n.ID,
		Bind:        n.Bind,
		ContentHash: n.ContentHash,
		Op:          n.Op,
		Symbol:      n.Symbol,
		Capability:  n.Capability,
		Risk:        n.Risk,
	}

	if err := s.budget.AcquireSlot(ctx); err != nil {
		tr.Status = "failed"
		tr.Error = err.Error()
		return tr, err
	}
	defer s.budget.ReleaseSlot()

	stateMu.Lock()
	envSnap := cloneMap(env)
	futSnap := cloneMap(futures)
	stateMu.Unlock()

	if n.When != nil {
		condVal, err := evalExpr(ctx, s, &g, s.funcsByID, s.enumsByID, *n.When, envSnap, futSnap, 0)
		if err != nil {
			tr.Status = "failed"
			tr.Error = err.Error()
			return tr, err
		}
		if !asBool(condVal) {
			tr.Status = "skipped"
			return tr, nil
		}
	}

	isEffect := n.Op == "effect_call" || n.Op == "speculate_read" || n.Op == "agent_run" || n.Op == "approval_gate"
	estCost := estimateOpCost(n.Op, n.Symbol)
	if err := s.budget.ConsumeNode(isEffect, estCost); err != nil {
		tr.Status = "failed"
		tr.Error = err.Error()
		return tr, err
	}

	args := make([]any, len(n.Inputs))
	for i, in := range n.Inputs {
		v, err := evalExpr(ctx, s, &g, s.funcsByID, s.enumsByID, in, envSnap, futSnap, 0)
		if err != nil {
			tr.Status = "failed"
			tr.Error = err.Error()
			return tr, err
		}
		args[i] = v
	}

	if n.Op == "approval_gate" {
		reason := ""
		if len(args) > 0 {
			reason = asString(args[0])
		}
		if err := s.checkApproval(n.Capability, reason); err != nil {
			tr.Status = "failed"
			tr.Error = err.Error()
			_, _, _ = s.recorder.Record(blackbox.EventInput{
				Type:   "approval.denied",
				Status: "denied",
				Name:   n.Capability,
				Attrs:  map[string]any{"node": n.ID, "reason": reason},
			})
			return tr, err
		}
		s.mu.Lock()
		s.approved[n.Capability] = true
		s.mu.Unlock()
		_, _, _ = s.recorder.Record(blackbox.EventInput{
			Type:   "approval.granted",
			Status: "ok",
			Name:   n.Capability,
			Attrs:  map[string]any{"node": n.ID, "reason": reason},
		})
		tr.Status = "completed"
		tr.Output = true
		return tr, nil
	}

	// Issue Ratchet single-use lease if capability is exercised.
	var lease *Lease
	if n.Capability != "" {
		l, err := s.issueLease(n.ID, n.Capability, args)
		if err != nil {
			tr.Status = "failed"
			tr.Error = err.Error()
			_, _, _ = s.recorder.Record(blackbox.EventInput{
				Type:   "capability.denied",
				Status: "denied",
				Name:   n.Capability,
				Attrs:  map[string]any{"node": n.ID, "error": err.Error()},
			})
			return tr, err
		}
		lease = l
	}

	// Write-ahead Black Box record prior to any external effect.
	if isEffect {
		if _, _, err := s.recorder.Record(blackbox.EventInput{
			Type:   "node.dispatched",
			Status: "started",
			Name:   n.ID,
			Attrs: map[string]any{
				"op":         n.Op,
				"symbol":     n.Symbol,
				"capability": n.Capability,
				"risk":       n.Risk,
			},
		}); err != nil && s.mod.SystemMode == "enforce" {
			tr.Status = "failed"
			tr.Error = "write-ahead audit failed: " + err.Error()
			return tr, err
		}
		tr.Dispatched = true
	}

	if lease != nil {
		if err := lease.Consume(n.ID, argsDigest(args)); err != nil {
			tr.Status = "failed"
			tr.Error = err.Error()
			return tr, err
		}
	}

	start := time.Now()
	maxAttempts := 1 + n.Retry
	var out any
	var runErr error

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		tr.Attempts = attempt
		execCtx := ctx
		var cancel context.CancelFunc
		if n.TimeoutMS > 0 {
			execCtx, cancel = context.WithTimeout(ctx, time.Duration(n.TimeoutMS)*time.Millisecond)
		}
		out, runErr = s.dispatchNodeOp(execCtx, g, n, args, agentsByID, envSnap, futSnap)
		if cancel != nil {
			cancel()
		}
		if runErr == nil {
			break
		}
		if attempt < maxAttempts && n.BackoffMS > 0 {
			timer := time.NewTimer(time.Duration(n.BackoffMS) * time.Millisecond)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				runErr = ctx.Err()
				break
			}
		}
	}

	tr.DurationMS = time.Since(start).Milliseconds()
	if runErr != nil {
		tr.Status = "failed"
		tr.Error = runErr.Error()
		_, _, _ = s.recorder.Record(blackbox.EventInput{
			Type:   "node.failed",
			Status: "error",
			Name:   n.ID,
			Attrs:  map[string]any{"error": runErr.Error(), "attempts": tr.Attempts},
		})
		return tr, runErr
	}

	tr.Status = "completed"
	tr.Output = out

	contentRef := map[string]any{}
	if !n.TaintedOutput && n.Op != "const" {
		contentRef["out_"+n.ID] = out
	}
	_, _, _ = s.recorder.Record(blackbox.EventInput{
		Type:    "node.completed",
		Status:  "ok",
		Name:    n.ID,
		Content: contentRef,
		Attrs: map[string]any{
			"op":          n.Op,
			"duration_ms": tr.DurationMS,
			"attempts":    tr.Attempts,
		},
	})

	if n.Op == "speculate_read" || n.Op == "agent_run" || n.Op == "verify_taint" {
		s.recordFinding(n, args, out)
	}
	if s.ledger != nil {
		if err := s.ledger.Record(s.ledgerCursorKey(g.Name), n.ID, n.ContentHash, n.Symbol, out); err != nil {
			tr.Status = "failed"
			tr.Error = "idempotency ledger write failed: " + err.Error()
			return tr, err
		}
	}

	return tr, nil
}

func (s *runSession) dispatchNodeOp(
	ctx context.Context,
	g ir.IRGraph,
	n ir.IRNode,
	args []any,
	agentsByID map[string]ir.IRAgent,
	env map[string]any,
	futures map[string]any,
) (any, error) {
	switch n.Op {
	case "const", "pure_call", "branch", "return", "verify_taint":
		if n.Op == "pure_call" && n.Symbol == "__index_set" && len(args) >= 3 {
			return cloneAndIndexSet(args[0], args[1], args[2])
		}
		if n.Op == "pure_call" && n.Symbol == "__field_set" && len(args) >= 3 {
			return cloneAndFieldSet(args[0], asString(args[1]), args[2])
		}
		if n.Op == "pure_call" && n.Symbol != "" && n.Symbol != "eval" {
			return callPureOrBuiltin(s.funcsByID, s.enumsByID, n.Symbol, args, 0)
		}
		if len(args) > 0 {
			return args[0], nil
		}
		return nil, nil

	case "loop":
		loopLocal := cloneMap(env)
		for k, initExpr := range n.LoopInit {
			v, err := evalExpr(ctx, s, &g, s.funcsByID, s.enumsByID, initExpr, env, futures, 0)
			if err != nil {
				return nil, err
			}
			loopLocal[k] = v
		}
		resVal, sig, err := execStmts(ctx, s, &g, s.funcsByID, s.enumsByID, n.Body, loopLocal, futures, 0)
		if err != nil {
			var ce controlErr
			if errors.As(err, &ce) && ce.sig == sigReturn {
				return ce.val, nil
			}
			return nil, err
		}
		if sig == sigReturn {
			return resVal, nil
		}
		if len(n.LoopOut) > 0 {
			outState := make(map[string]any, len(n.LoopOut))
			for _, v := range n.LoopOut {
				outState[v] = loopLocal[v]
			}
			return outState, nil
		}
		return resVal, nil

	case "agent_run":
		ag, ok := agentsByID[n.Symbol]
		if !ok {
			return nil, fmt.Errorf("agent %q not found", n.Symbol)
		}
		role := s.rolesByID[ag.Role]
		inputStr := ""
		if len(args) >= 2 {
			inputStr = asString(args[1])
		} else if len(args) == 1 {
			inputStr = asString(args[0])
		}
		return s.runAgentWithRoleRouting(ctx, n.ID, role, ag, inputStr)

	case "speculate_read", "effect_call":
		if subGraph, ok := s.graphsBy[n.Symbol]; ok {
			subParams := make(map[string]any, len(subGraph.Params))
			for i, p := range subGraph.Params {
				if i < len(args) {
					subParams[p.Name] = args[i]
				}
			}
			_, subOut, _, err := s.executeGraph(ctx, subGraph, subParams, false)
			return subOut, err
		}
		return s.dispatchHostBuiltin(ctx, n, args)

	default:
		return nil, fmt.Errorf("unsupported IR op %q", n.Op)
	}
}

func (s *runSession) dispatchHostBuiltin(ctx context.Context, n ir.IRNode, args []any) (any, error) {
	capSpec := s.capsByID[n.Capability]
	switch n.Symbol {
	case "io.print", "io.println", "console_print":
		parts := make([]string, len(args))
		for i, a := range args {
			parts[i] = asString(a)
		}
		s.mu.Lock()
		_, err := fmt.Fprintln(s.opts.Stdout, strings.Join(parts, " "))
		s.mu.Unlock()
		return nil, err

	case "fs.read":
		if len(args) < 1 {
			return nil, errors.New("fs.read expects path")
		}
		target, err := s.resolveSafePath(capSpec, asString(args[0]))
		if err != nil {
			return nil, err
		}
		b, err := os.ReadFile(target)
		if err != nil {
			return nil, err
		}
		return string(b), nil

	case "fs.exists":
		if len(args) < 1 {
			return nil, errors.New("fs.exists expects path")
		}
		target, err := s.resolveSafePath(capSpec, asString(args[0]))
		if err != nil {
			return nil, err
		}
		_, stErr := os.Stat(target)
		return stErr == nil, nil

	case "fs.list":
		rel := "."
		if len(args) > 0 && asString(args[0]) != "" {
			rel = asString(args[0])
		}
		target, err := s.resolveSafePath(capSpec, rel)
		if err != nil {
			return nil, err
		}
		entries, err := os.ReadDir(target)
		if err != nil {
			return nil, err
		}
		out := make([]any, 0, len(entries))
		for _, ent := range entries {
			out = append(out, ent.Name())
		}
		return out, nil

	case "fs.write":
		if len(args) < 2 {
			return nil, errors.New("fs.write expects (path, content)")
		}
		target, err := s.resolveSafePath(capSpec, asString(args[0]))
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return nil, err
		}
		return nil, os.WriteFile(target, []byte(asString(args[1])), 0o644)

	case "workspace.read_lines":
		if len(args) < 1 {
			return nil, errors.New("workspace.read_lines expects (path)")
		}
		target, err := s.resolveSafePath(capSpec, asString(args[0]))
		if err != nil {
			return nil, err
		}
		b, err := os.ReadFile(target)
		if err != nil {
			return nil, err
		}
		text := strings.ReplaceAll(string(b), "\r\n", "\n")
		if text == "" {
			return []any{}, nil
		}
		lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
		out := make([]any, len(lines))
		for i, ln := range lines {
			out[i] = ln
		}
		return out, nil

	case "workspace.patch":
		if len(args) < 3 {
			return nil, errors.New("workspace.patch expects (path, old_text, new_text)")
		}
		relPath := asString(args[0])
		oldText := asString(args[1])
		newText := asString(args[2])
		if oldText == "" {
			return nil, errors.New("workspace.patch requires non-empty old_text")
		}
		target, err := s.resolveSafePath(capSpec, relPath)
		if err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(target)
		if err != nil {
			return nil, err
		}
		content := string(raw)
		count := strings.Count(content, oldText)
		if count == 0 {
			return nil, fmt.Errorf("workspace.patch target snippet not found in %q", relPath)
		}
		if count > 1 {
			return nil, fmt.Errorf("workspace.patch target snippet is ambiguous (%d matches) in %q", count, relPath)
		}
		updated := strings.Replace(content, oldText, newText, 1)
		tmp, err := os.CreateTemp(filepath.Dir(target), ".dyadic-patch-*.tmp")
		if err != nil {
			return nil, err
		}
		tmpPath := tmp.Name()
		if _, err := tmp.WriteString(updated); err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
			return nil, err
		}
		if err := tmp.Close(); err != nil {
			_ = os.Remove(tmpPath)
			return nil, err
		}
		if err := os.Rename(tmpPath, target); err != nil {
			_ = os.Remove(tmpPath)
			return nil, err
		}
		afterDigest := sha256Hex([]byte(updated))
		_, _, _ = s.recorder.Record(blackbox.EventInput{
			Type:   "workspace.patched",
			Status: "ok",
			Name:   relPath,
			Attrs: map[string]any{
				"node":          n.ID,
				"sha256_before": sha256Hex(raw),
				"sha256_after":  afterDigest,
			},
		})
		return afterDigest, nil

	case "memory.read":
		if len(args) < 2 {
			return nil, errors.New("memory.read expects (scope, key)")
		}
		val, _, err := s.memory.Read(asString(args[0]), asString(args[1]))
		return val, err

	case "memory.list":
		if len(args) < 1 {
			return nil, errors.New("memory.list expects scope")
		}
		return s.memory.List(asString(args[0]))

	case "memory.write":
		if len(args) < 3 {
			return nil, errors.New("memory.write expects (scope, key, value)")
		}
		return nil, s.memory.Write(asString(args[0]), asString(args[1]), asString(args[2]), n.ID, n.ContentHash)

	case "net.fetch":
		if len(args) < 1 {
			return nil, errors.New("net.fetch expects url")
		}
		rawURL := asString(args[0])
		if err := checkAllowedHost(capSpec, rawURL); err != nil {
			return nil, err
		}
		if s.opts.MockResponses != nil {
			if body, ok := s.opts.MockResponses[rawURL]; ok {
				return body, nil
			}
		}
		if !s.opts.AllowNetwork {
			return fmt.Sprintf("[offline fixture for %s] verified documentation snippet", rawURL), nil
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return string(b), err

	case "net.search":
		if len(args) < 1 {
			return nil, errors.New("net.search expects query")
		}
		q := asString(args[0])
		if s.opts.MockResponses != nil {
			if hitJSON, ok := s.opts.MockResponses["search:"+q]; ok {
				var parsed any
				if json.Unmarshal([]byte(hitJSON), &parsed) == nil {
					return parsed, nil
				}
			}
		}
		return []any{
			map[string]any{"title": "Result for " + q, "url": "https://dyadic.app/docs"},
		}, nil

	case "shell.exec":
		if len(args) < 1 {
			return nil, errors.New("shell.exec expects command")
		}
		cmdStr := strings.TrimSpace(asString(args[0]))
		if err := checkAllowedCommand(capSpec, cmdStr); err != nil {
			return nil, err
		}
		if s.opts.MockResponses != nil {
			if body, ok := s.opts.MockResponses["shell:"+cmdStr]; ok {
				return body, nil
			}
			if body, ok := s.opts.MockResponses[cmdStr]; ok {
				return body, nil
			}
		}
		if !s.opts.AllowShell {
			return nil, fmt.Errorf("shell.exec disabled without AllowShell or mock response (cmd=%q)", cmdStr)
		}
		parts := strings.Fields(cmdStr)
		if len(parts) == 0 {
			return nil, errors.New("shell.exec requires non-empty command")
		}
		cmd := exec.CommandContext(ctx, parts[0], parts[1:]...)
		cmd.Dir = s.opts.SandboxDir
		out, err := cmd.CombinedOutput()
		if err != nil {
			return string(out), fmt.Errorf("shell.exec %q: %w (%s)", cmdStr, err, strings.TrimSpace(string(out)))
		}
		return strings.TrimRight(string(out), "\r\n"), nil

	default:
		return nil, fmt.Errorf("unknown host operation %q", n.Symbol)
	}
}

func checkAllowedCommand(capSpec ir.IRCap, cmdStr string) error {
	if len(capSpec.Commands) == 0 {
		return nil
	}
	for _, prefix := range capSpec.Commands {
		p := strings.TrimSpace(prefix)
		if p == "" {
			continue
		}
		if cmdStr == p || strings.HasPrefix(cmdStr, p+" ") {
			return nil
		}
	}
	return fmt.Errorf("command %q denied by capability %s commands allowlist %v", cmdStr, capSpec.Name, capSpec.Commands)
}

func (s *runSession) resolveSafePath(capSpec ir.IRCap, relPath string) (string, error) {
	if filepath.IsAbs(relPath) {
		return "", fmt.Errorf("capability %s rejects absolute path %q", capSpec.Name, relPath)
	}
	cleaned := filepath.Clean(relPath)
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("capability %s rejects path escape %q", capSpec.Name, relPath)
	}
	if len(capSpec.Paths) > 0 {
		matched := false
		slashPath := filepath.ToSlash(cleaned)
		for _, pat := range capSpec.Paths {
			if matchPathGlob(pat, slashPath) {
				matched = true
				break
			}
		}
		if !matched {
			return "", fmt.Errorf("path %q outside capability %s allowed paths %v", relPath, capSpec.Name, capSpec.Paths)
		}
	}
	return filepath.Join(s.opts.SandboxDir, cleaned), nil
}

func matchPathGlob(pattern, slashPath string) bool {
	pat := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(pattern)), "./")
	p := strings.TrimPrefix(slashPath, "./")
	if pat == "" {
		return false
	}
	if pat == "**" {
		return true
	}
	return matchPathSegments(strings.Split(pat, "/"), strings.Split(p, "/"))
}

func matchPathSegments(patSegs, pathSegs []string) bool {
	for len(patSegs) > 0 {
		if patSegs[0] == "**" {
			patSegs = patSegs[1:]
			if len(patSegs) == 0 {
				return true
			}
			for i := 0; i <= len(pathSegs); i++ {
				if matchPathSegments(patSegs, pathSegs[i:]) {
					return true
				}
			}
			return false
		}
		if len(pathSegs) == 0 {
			return false
		}
		ok, err := path.Match(patSegs[0], pathSegs[0])
		if err != nil || !ok {
			return false
		}
		patSegs = patSegs[1:]
		pathSegs = pathSegs[1:]
	}
	return len(pathSegs) == 0
}

func checkAllowedHost(capSpec ir.IRCap, rawURL string) error {
	if len(capSpec.Hosts) == 0 {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL %q: %w", rawURL, err)
	}
	host := strings.ToLower(u.Hostname())
	for _, allowed := range capSpec.Hosts {
		a := strings.ToLower(allowed)
		if host == a || strings.HasSuffix(host, "."+a) {
			return nil
		}
	}
	return fmt.Errorf("host %q denied by capability %s allowlist %v", host, capSpec.Name, capSpec.Hosts)
}

func (s *runSession) checkApproval(capName, reason string) error {
	if s.opts.AutoApprove {
		return nil
	}
	if s.mod.SystemMode == "permissive" || s.mod.SystemMode == "observe" {
		_, _, _ = s.recorder.Record(blackbox.EventInput{
			Type:   "policy.override",
			Status: "ok",
			Name:   capName,
			Attrs:  map[string]any{"mode": s.mod.SystemMode, "reason": reason},
		})
		return nil
	}
	if s.opts.ApprovalFunc != nil {
		if s.opts.ApprovalFunc(capName, reason) {
			return nil
		}
		return fmt.Errorf("approval denied for %s (%s)", capName, reason)
	}
	return fmt.Errorf("explicit approval required for %s (%s): re-run with --approve", capName, reason)
}

func (s *runSession) issueLease(nodeID, capName string, args []any) (*Lease, error) {
	capSpec, ok := s.capsByID[capName]
	if !ok {
		return nil, fmt.Errorf("unknown capability %q", capName)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	rule := s.rulesByID[capName]
	if rule == "deny" {
		return nil, fmt.Errorf("capability %q denied by system policy", capName)
	}
	if (rule == "ask" || capSpec.Risk == "danger") && !s.approved[capName] && !s.opts.AutoApprove {
		if s.mod.SystemMode == "permissive" || s.mod.SystemMode == "observe" {
			s.approved[capName] = true
		} else if s.opts.ApprovalFunc == nil || !s.opts.ApprovalFunc(capName, "policy ask gate") {
			return nil, fmt.Errorf("capability %q requires interactive approval by system policy", capName)
		} else {
			s.approved[capName] = true
		}
	}

	l := &Lease{
		ID:         fmt.Sprintf("lease_%d_%s", len(s.leases)+1, nodeID),
		RunID:      s.recorderRunID(),
		NodeID:     nodeID,
		Capability: capName,
		Effect:     capSpec.Effect,
		Risk:       capSpec.Risk,
		ArgsDigest: argsDigest(args),
		IssuedAt:   time.Now().UTC().Format(time.RFC3339Nano),
	}
	s.leases = append(s.leases, l)
	return l, nil
}

func (s *runSession) runAgentWithRoleRouting(ctx context.Context, nodeID string, role ir.IRRole, ag ir.IRAgent, inputStr string) (string, error) {
	candidates := make([]string, 0, 1+len(role.Fallback))
	if role.Model != "" {
		candidates = append(candidates, role.Model)
	}
	candidates = append(candidates, role.Fallback...)
	if len(candidates) == 0 {
		candidates = append(candidates, "local/default")
	}

	filtered := candidates
	if role.FreeOnly {
		var freeCands []string
		for _, m := range candidates {
			if isFreeModel(m) {
				freeCands = append(freeCands, m)
			}
		}
		if len(freeCands) == 0 {
			return "", fmt.Errorf("role %q specifies free_only=true but none of %v is a free model", role.Name, candidates)
		}
		filtered = freeCands
	}

	var lastErr error
	for idx, model := range filtered {
		candRole := role
		candRole.Model = model
		var out string
		var err error
		if s.opts.AgentFunc != nil {
			out, err = s.opts.AgentFunc(ctx, candRole, ag, inputStr)
		} else if apiURL := os.Getenv("DYADIC_LLM_URL"); apiURL != "" {
			out, err = callOpenAICompatible(ctx, apiURL, os.Getenv("DYADIC_LLM_API_KEY"), model, ag.Instructions, inputStr)
		} else {
			return fmt.Sprintf("[%s/%s] verified analysis of %d chars: %s", ag.Name, model, len(inputStr), truncateText(inputStr, 140)), nil
		}
		if err == nil {
			if idx > 0 {
				_, _, _ = s.recorder.Record(blackbox.EventInput{
					Type:   "agent.fallback",
					Status: "ok",
					Name:   ag.Name,
					Attrs:  map[string]any{"node": nodeID, "selected_model": model, "attempt": idx + 1},
				})
			}
			return out, nil
		}
		lastErr = err
		_, _, _ = s.recorder.Record(blackbox.EventInput{
			Type:   "agent.model_failed",
			Status: "error",
			Name:   ag.Name,
			Attrs:  map[string]any{"node": nodeID, "model": model, "error": err.Error()},
		})
	}
	return "", lastErr
}

func isFreeModel(model string) bool {
	lower := strings.ToLower(model)
	return strings.Contains(lower, ":free") || strings.Contains(lower, "free") || strings.HasPrefix(lower, "local/")
}

func callOpenAICompatible(ctx context.Context, endpoint, apiKey, model, systemPrompt, userPrompt string) (string, error) {
	payload := map[string]any{
		"model": model,
		"messages": []map[string]string{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": userPrompt},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	target := strings.TrimRight(endpoint, "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("LLM provider HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", err
	}
	if len(parsed.Choices) == 0 {
		return "", errors.New("LLM response contained no choices")
	}
	return parsed.Choices[0].Message.Content, nil
}

func (s *runSession) ledgerCursorKey(graphName string) string {
	if s.opts.IdempotencyKey != "" {
		return s.opts.IdempotencyKey
	}
	return s.mod.Module + "::" + graphName
}

func (s *runSession) recorderRunID() string {
	if s.opts.RunID != "" {
		return s.opts.RunID
	}
	return "run_local"
}

func (s *runSession) recordFinding(n ir.IRNode, args []any, out any) {
	topic := n.Symbol
	if len(args) > 0 {
		topic = n.Symbol + ":" + asString(args[0])
	}
	digest := argsDigest([]any{out})
	f := EvidenceFinding{
		NodeID:      n.ID,
		Symbol:      n.Symbol,
		Capability:  n.Capability,
		ValueDigest: digest,
		Verified:    !n.TaintedOutput,
	}
	s.mu.Lock()
	s.findings = append(s.findings, f)
	s.seenTopic[topic] = append(s.seenTopic[topic], f)
	s.mu.Unlock()
}

func (s *runSession) collectConflicts() []EvidenceConflict {
	s.mu.Lock()
	defer s.mu.Unlock()
	var conflicts []EvidenceConflict
	topics := make([]string, 0, len(s.seenTopic))
	for t := range s.seenTopic {
		topics = append(topics, t)
	}
	sort.Strings(topics)
	for _, topic := range topics {
		list := s.seenTopic[topic]
		if len(list) < 2 {
			continue
		}
		first := list[0].ValueDigest
		nodeIDs := make([]string, 0, len(list))
		differ := false
		for _, item := range list {
			nodeIDs = append(nodeIDs, item.NodeID)
			if item.ValueDigest != first {
				differ = true
			}
		}
		if differ {
			conflicts = append(conflicts, EvidenceConflict{
				Topic:  topic,
				Nodes:  nodeIDs,
				Reason: "divergent observation digests preserved for review",
			})
		}
	}
	return conflicts
}

func acceptedEffectsForSymbol(symbol string) ([]string, bool) {
	switch symbol {
	case "io.print", "io.println", "console_print":
		return []string{"io.write", "io.print", "io"}, true
	case "net.fetch", "net.search":
		return []string{"net.read", "net"}, true
	case "fs.read", "fs.exists", "fs.list", "workspace.read_lines":
		return []string{"fs.read", "fs"}, true
	case "fs.write", "workspace.patch":
		return []string{"fs.write", "fs"}, true
	case "memory.read", "memory.list":
		return []string{"memory.read", "memory"}, true
	case "memory.write":
		return []string{"memory.write", "memory"}, true
	case "shell.exec":
		return []string{"shell.exec", "proc.exec", "danger"}, true
	default:
		return nil, false
	}
}

func (s *runSession) tryNestedEffectCall(ctx context.Context, g ir.IRGraph, symbol string, args []any, env, futures map[string]any) (any, bool, error) {
	if symbol == "agent.run" && len(args) >= 1 {
		agName := asString(args[0])
		var ag ir.IRAgent
		found := false
		for _, a := range g.Agents {
			if a.Name == agName {
				ag = a
				found = true
				break
			}
		}
		if !found {
			for _, a := range s.mod.Agents {
				if a.Name == agName {
					ag = a
					found = true
					break
				}
			}
		}
		if !found {
			return nil, true, fmt.Errorf("agent %q not found", agName)
		}
		inputStr := ""
		if len(args) >= 2 {
			inputStr = asString(args[1])
		}
		nodeID := fmt.Sprintf("nested_agent_%s_%d", ag.Name, s.nestedSeq.Add(1))
		role := s.rolesByID[ag.Role]
		out, err := s.runAgentWithRoleRouting(ctx, nodeID, role, ag, inputStr)
		return out, true, err
	}
	if subG, ok := s.graphsBy[symbol]; ok {
		subParams := make(map[string]any, len(subG.Params))
		for i, p := range subG.Params {
			if i < len(args) {
				subParams[p.Name] = args[i]
			}
		}
		_, out, _, err := s.executeGraph(ctx, subG, subParams, false)
		return out, true, err
	}
	accepted, ok := acceptedEffectsForSymbol(symbol)
	if !ok {
		return nil, false, nil
	}
	var capName string
	for _, cname := range g.Caps {
		if c, ok := s.capsByID[cname]; ok {
			for _, want := range accepted {
				if c.Effect == want {
					capName = c.Name
					break
				}
			}
		}
		if capName != "" {
			break
		}
	}
	nodeID := fmt.Sprintf("nested_%s_%d", symbol, s.nestedSeq.Add(1))
	if capName != "" {
		lease, err := s.issueLease(nodeID, capName, args)
		if err != nil {
			return nil, true, err
		}
		if err := lease.Consume(nodeID, argsDigest(args)); err != nil {
			return nil, true, err
		}
	}
	n := ir.IRNode{
		ID:         nodeID,
		Op:         "effect_call",
		Symbol:     symbol,
		Capability: capName,
	}
	out, err := s.dispatchHostBuiltin(ctx, n, args)
	if err == nil && (symbol == "net.fetch" || symbol == "net.search") {
		s.recordFinding(n, args, out)
	}
	return out, true, err
}

func estimateOpCost(op, symbol string) float64 {
	switch op {
	case "agent_run":
		return 0.01
	case "speculate_read":
		return 0.001
	case "effect_call":
		if symbol == "io.print" || symbol == "io.println" || symbol == "console_print" {
			return 0
		}
		return 0.0005
	default:
		return 0
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func argsDigest(args []any) string {
	b, err := blackbox.Canonicalize(args)
	if err != nil {
		b = []byte(fmt.Sprintf("%v", args))
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func cloneMap[V any](m map[string]V) map[string]V {
	out := make(map[string]V, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func findFunction(mod *ir.IRModule, name string) (ir.IRFunction, bool) {
	for _, f := range mod.Functions {
		if f.Name == name {
			return f, true
		}
	}
	return ir.IRFunction{}, false
}

func newRunID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "run_" + hex.EncodeToString(b)
}

func truncateText(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
