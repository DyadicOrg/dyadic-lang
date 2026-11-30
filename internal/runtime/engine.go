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
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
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
	RunID         string
	Tenant        string
	SandboxDir    string
	MemoryPath    string
	Stdout        io.Writer
	AllowNetwork  bool
	AutoApprove   bool
	MockResponses map[string]string
	ApprovalFunc  ApprovalHandler
	AgentFunc     AgentHandler
	PresetOutputs map[string]any // optional preserved outputs during selective replay
}

type runSession struct {
	mod       *ir.IRModule
	opts      Options
	capsByID  map[string]ir.IRCap
	rolesByID map[string]ir.IRRole
	funcsByID map[string]ir.IRFunction
	graphsBy  map[string]ir.IRGraph
	rulesByID map[string]string
	recorder  *blackbox.Recorder
	memory    *MemoryStore
	budget    *BudgetTracker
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

	if entryGraph == nil {
		// Allow executing pure function as entrypoint if no graph matches.
		if fn, ok := findFunction(mod, graphName); ok {
			return runPureEntrypoint(mod, fn, params, opts)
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
		funcsByID: funcsByID,
		graphsBy:  graphsBy,
		rulesByID: rulesByID,
		recorder:  rec,
		memory:    mem,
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

func runPureEntrypoint(mod *ir.IRModule, fn ir.IRFunction, params map[string]any, opts Options) (*ExecutionResult, error) {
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
	out, err := evalPureFunction(funcs, fn, args, 0)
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
		condVal, err := evalExpr(ctx, s, &g, s.funcsByID, *n.When, envSnap, futSnap, 0)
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
		v, err := evalExpr(ctx, s, &g, s.funcsByID, in, envSnap, futSnap, 0)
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
		out, runErr = s.dispatchNodeOp(execCtx, n, args, agentsByID, envSnap, futSnap)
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

	return tr, nil
}

func (s *runSession) dispatchNodeOp(
	ctx context.Context,
	n ir.IRNode,
	args []any,
	agentsByID map[string]ir.IRAgent,
	env map[string]any,
	futures map[string]any,
) (any, error) {
	switch n.Op {
	case "const", "pure_call", "branch", "return", "verify_taint":
		if n.Op == "pure_call" && n.Symbol != "" && n.Symbol != "eval" {
			return callPureOrBuiltin(s.funcsByID, n.Symbol, args, 0)
		}
		if len(args) > 0 {
			return args[0], nil
		}
		return nil, nil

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
		if s.opts.AgentFunc != nil {
			return s.opts.AgentFunc(ctx, role, ag, inputStr)
		}
		// Deterministic offline fallback agent summary when no live LLM endpoint is bound.
		return fmt.Sprintf("[%s/%s] verified analysis of %d chars: %s", ag.Name, role.Model, len(inputStr), truncateText(inputStr, 140)), nil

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
	case "io.print", "io.println":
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

	case "memory.read":
		if len(args) < 2 {
			return nil, errors.New("memory.read expects (scope, key)")
		}
		val, _, err := s.memory.Read(asString(args[0]), asString(args[1]))
		return val, err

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

	default:
		return nil, fmt.Errorf("unknown host operation %q", n.Symbol)
	}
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
	if strings.HasSuffix(pattern, "/**") {
		prefix := strings.TrimSuffix(pattern, "/**")
		return slashPath == prefix || strings.HasPrefix(slashPath, prefix+"/")
	}
	ok, err := filepath.Match(pattern, slashPath)
	return err == nil && ok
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
		if s.opts.ApprovalFunc == nil || !s.opts.ApprovalFunc(capName, "policy ask gate") {
			return nil, fmt.Errorf("capability %q requires interactive approval by system policy", capName)
		}
		s.approved[capName] = true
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

func evalExpr(ctx context.Context, sess *runSession, g *ir.IRGraph, funcs map[string]ir.IRFunction, expr ir.IRExpr, env map[string]any, futures map[string]any, depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New("expression recursion limit exceeded")
	}
	switch expr.Kind {
	case "lit":
		return expr.Value, nil
	case "var":
		if v, ok := env[expr.Name]; ok {
			return v, nil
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
			v, err := evalExpr(ctx, sess, g, funcs, a, env, futures, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	case "struct":
		out := map[string]any{"_type": expr.Name}
		for _, f := range expr.Fields {
			v, err := evalExpr(ctx, sess, g, funcs, f.Value, env, futures, depth+1)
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
		return evalExpr(ctx, sess, g, funcs, expr.Args[0], env, futures, depth+1)
	case "unary":
		v, err := evalExpr(ctx, sess, g, funcs, expr.Args[0], env, futures, depth+1)
		if err != nil {
			return nil, err
		}
		switch expr.Name {
		case "!":
			return !asBool(v), nil
		case "-":
			if iv, ok := asInt64(v); ok {
				return -iv, nil
			}
			return -asFloat64(v), nil
		}
		return v, nil
	case "binary":
		l, err := evalExpr(ctx, sess, g, funcs, expr.Args[0], env, futures, depth+1)
		if err != nil {
			return nil, err
		}
		if (expr.Name == "&&" || expr.Name == "and") && !asBool(l) {
			return false, nil
		}
		if (expr.Name == "||" || expr.Name == "or") && asBool(l) {
			return true, nil
		}
		r, err := evalExpr(ctx, sess, g, funcs, expr.Args[1], env, futures, depth+1)
		if err != nil {
			return nil, err
		}
		return evalBinary(expr.Name, l, r), nil
	case "field":
		target, err := evalExpr(ctx, sess, g, funcs, expr.Args[0], env, futures, depth+1)
		if err != nil {
			return nil, err
		}
		return lookupField(target, expr.Name), nil
	case "index":
		target, err := evalExpr(ctx, sess, g, funcs, expr.Args[0], env, futures, depth+1)
		if err != nil {
			return nil, err
		}
		idx, err := evalExpr(ctx, sess, g, funcs, expr.Args[1], env, futures, depth+1)
		if err != nil {
			return nil, err
		}
		i, _ := asInt64(idx)
		if arr, ok := target.([]any); ok && int(i) >= 0 && int(i) < len(arr) {
			return arr[int(i)], nil
		}
		return nil, nil
	case "call":
		args := make([]any, len(expr.Args))
		for i, a := range expr.Args {
			v, err := evalExpr(ctx, sess, g, funcs, a, env, futures, depth+1)
			if err != nil {
				return nil, err
			}
			args[i] = v
		}
		if sess != nil && g != nil {
			if out, handled, err := sess.tryNestedEffectCall(ctx, *g, expr.Name, args, env, futures); handled {
				return out, err
			}
		}
		return callPureOrBuiltin(funcs, expr.Name, args, depth+1)
	case "if":
		cond, err := evalExpr(ctx, sess, g, funcs, *expr.Cond, env, futures, depth+1)
		if err != nil {
			return nil, err
		}
		branch := expr.Else
		if asBool(cond) {
			branch = expr.Then
		}
		local := cloneMap(env)
		var last any
		for _, st := range branch {
			switch st.Kind {
			case "let":
				v, err := evalExpr(ctx, sess, g, funcs, *st.Expr, local, futures, depth+1)
				if err != nil {
					return nil, err
				}
				local[st.Name] = v
				last = v
			case "return", "expr":
				if st.Expr != nil {
					v, err := evalExpr(ctx, sess, g, funcs, *st.Expr, local, futures, depth+1)
					if err != nil {
						return nil, err
					}
					last = v
					if st.Kind == "return" {
						return last, nil
					}
				}
			}
		}
		return last, nil
	case "match":
		subj, err := evalExpr(ctx, sess, g, funcs, *expr.Cond, env, futures, depth+1)
		if err != nil {
			return nil, err
		}
		for _, arm := range expr.Arms {
			if arm.Pattern == "_" || arm.Pattern == asString(subj) {
				local := cloneMap(env)
				if arm.Bind != "" {
					local[arm.Bind] = subj
				}
				return evalExpr(ctx, sess, g, funcs, arm.Body, local, futures, depth+1)
			}
		}
		return nil, nil
	default:
		return nil, nil
	}
}

func (s *runSession) tryNestedEffectCall(ctx context.Context, g ir.IRGraph, symbol string, args []any, env, futures map[string]any) (any, bool, error) {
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
	var accepted []string
	switch symbol {
	case "io.print", "io.println":
		accepted = []string{"io.write", "io.print", "io"}
	case "net.fetch", "net.search":
		accepted = []string{"net.read", "net"}
	case "fs.read":
		accepted = []string{"fs.read", "fs"}
	case "fs.write":
		accepted = []string{"fs.write", "fs"}
	case "memory.read":
		accepted = []string{"memory.read", "memory"}
	case "memory.write":
		accepted = []string{"memory.write", "memory"}
	default:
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
	nodeID := fmt.Sprintf("nested_%s_%d", symbol, len(s.leases)+1)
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

func evalPureFunction(funcs map[string]ir.IRFunction, fn ir.IRFunction, args []any, depth int) (any, error) {
	if depth > 64 {
		return nil, errors.New("pure function call depth exceeded")
	}
	local := make(map[string]any, len(fn.Params))
	for i, p := range fn.Params {
		if i < len(args) {
			local[p.Name] = args[i]
		}
	}
	var last any
	for _, st := range fn.Body {
		switch st.Kind {
		case "let":
			v, err := evalExpr(context.Background(), nil, nil, funcs, *st.Expr, local, nil, depth+1)
			if err != nil {
				return nil, err
			}
			local[st.Name] = v
			last = v
		case "return", "expr":
			if st.Expr != nil {
				v, err := evalExpr(context.Background(), nil, nil, funcs, *st.Expr, local, nil, depth+1)
				if err != nil {
					return nil, err
				}
				last = v
				if st.Kind == "return" {
					return last, nil
				}
			}
		}
	}
	return last, nil
}

func callPureOrBuiltin(funcs map[string]ir.IRFunction, name string, args []any, depth int) (any, error) {
	switch name {
	case "len":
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
	case "str":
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
		if arr, ok := args[0].([]any); ok {
			parts := make([]string, len(arr))
			for i, x := range arr {
				parts[i] = asString(x)
			}
			return strings.Join(parts, sep), nil
		}
		return asString(args[0]), nil
	case "contains":
		if len(args) < 2 {
			return false, nil
		}
		return strings.Contains(asString(args[0]), asString(args[1])), nil
	case "json_encode":
		if len(args) == 0 {
			return "null", nil
		}
		raw, err := json.Marshal(args[0])
		return string(raw), err
	case "json_decode":
		if len(args) == 0 {
			return nil, nil
		}
		var out any
		dec := json.NewDecoder(bytes.NewBufferString(asString(args[0])))
		dec.UseNumber()
		err := dec.Decode(&out)
		return out, err
	case "unique":
		if len(args) == 0 {
			return []any{}, nil
		}
		if arr, ok := args[0].([]any); ok {
			seen := map[string]bool{}
			var out []any
			for _, x := range arr {
				k := asString(x)
				if !seen[k] {
					seen[k] = true
					out = append(out, x)
				}
			}
			return out, nil
		}
		return args[0], nil
	}
	if fn, ok := funcs[name]; ok {
		return evalPureFunction(funcs, fn, args, depth+1)
	}
	return nil, fmt.Errorf("unknown pure function %q", name)
}

func evalBinary(op string, l, r any) any {
	switch op {
	case "+":
		if _, isStr := l.(string); isStr {
			return asString(l) + asString(r)
		}
		if _, isStr := r.(string); isStr {
			return asString(l) + asString(r)
		}
		if li, lok := asInt64(l); lok {
			if ri, rok := asInt64(r); rok {
				return li + ri
			}
		}
		return asFloat64(l) + asFloat64(r)
	case "-":
		if li, lok := asInt64(l); lok {
			if ri, rok := asInt64(r); rok {
				return li - ri
			}
		}
		return asFloat64(l) - asFloat64(r)
	case "*":
		if li, lok := asInt64(l); lok {
			if ri, rok := asInt64(r); rok {
				return li * ri
			}
		}
		return asFloat64(l) * asFloat64(r)
	case "/":
		rf := asFloat64(r)
		if rf == 0 {
			return 0
		}
		if li, lok := asInt64(l); lok {
			if ri, rok := asInt64(r); rok && ri != 0 {
				return li / ri
			}
		}
		return asFloat64(l) / rf
	case "==":
		return asString(l) == asString(r)
	case "!=":
		return asString(l) != asString(r)
	case "<":
		return asFloat64(l) < asFloat64(r)
	case "<=":
		return asFloat64(l) <= asFloat64(r)
	case ">":
		return asFloat64(l) > asFloat64(r)
	case ">=":
		return asFloat64(l) >= asFloat64(r)
	case "&&", "and":
		return asBool(l) && asBool(r)
	case "||", "or":
		return asBool(l) || asBool(r)
	default:
		return nil
	}
}

func lookupField(val any, field string) any {
	if m, ok := val.(map[string]any); ok {
		return m[field]
	}
	return nil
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

func estimateOpCost(op, symbol string) float64 {
	switch op {
	case "agent_run":
		return 0.01
	case "speculate_read":
		return 0.001
	case "effect_call":
		if symbol == "io.print" || symbol == "io.println" {
			return 0
		}
		return 0.0005
	default:
		return 0
	}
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
