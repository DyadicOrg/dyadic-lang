// Package replay implements content-addressed selective replay and side-effect safety gates
// comparing a prior (IRModule, ExecutionResult) against an updated IRModule.
package replay

import (
	"context"
	"errors"
	"fmt"

	"github.com/DyadicOrg/dyadic-lang/internal/ir"
	"github.com/DyadicOrg/dyadic-lang/internal/runtime"
)

type Action string

const (
	ActionPreserved     Action = "preserved"
	ActionRecheck       Action = "recheck"
	ActionRedo          Action = "redo"
	ActionBlockedEffect Action = "blocked_effect"
)

type NodePlan struct {
	ID              string `json:"id"`
	Op              string `json:"op"`
	Risk            string `json:"risk,omitempty"`
	Action          Action `json:"action"`
	Reason          string `json:"reason"`
	PrevContentHash string `json:"prev_content_hash,omitempty"`
	NextContentHash string `json:"next_content_hash"`
}

type ReplayPlan struct {
	Graph            string         `json:"graph"`
	PreservedCount   int            `json:"preserved_count"`
	RecheckCount     int            `json:"recheck_count"`
	RedoCount        int            `json:"redo_count"`
	BlockedCount     int            `json:"blocked_count"`
	Nodes            []NodePlan     `json:"nodes"`
	PreservedOutputs map[string]any `json:"-"`
}

// Plan classifies every node in nextMod's target graph against prevMod and priorTrace.
func Plan(prevMod *ir.IRModule, priorTrace *runtime.ExecutionResult, nextMod *ir.IRModule, graphName string) (*ReplayPlan, error) {
	if prevMod == nil || priorTrace == nil || nextMod == nil {
		return nil, errors.New("replay requires previous IR, recorded trace, and updated IR")
	}
	if graphName == "" {
		graphName = nextMod.Entrypoint
	}
	prevGraph := findGraph(prevMod, graphName)
	nextGraph := findGraph(nextMod, graphName)
	if nextGraph == nil {
		return nil, fmt.Errorf("graph %q not found in updated IR", graphName)
	}

	prevNodes := map[string]ir.IRNode{}
	if prevGraph != nil {
		for _, n := range prevGraph.Nodes {
			prevNodes[n.ID] = n
		}
	}

	plan := &ReplayPlan{
		Graph:            nextGraph.Name,
		PreservedOutputs: make(map[string]any),
	}

	nodeAction := make(map[string]Action, len(nextGraph.Nodes))
	for _, n := range nextGraph.Nodes {
		depsValid := true
		for _, depID := range n.DependsOn {
			if nodeAction[depID] != ActionPreserved {
				depsValid = false
				break
			}
		}

		prevN, hadPrev := prevNodes[n.ID]
		tr, hadTrace := priorTrace.Nodes[n.ID]

		var prevHash string
		if hadPrev {
			prevHash = prevN.ContentHash
		}

		np := NodePlan{
			ID:              n.ID,
			Op:              n.Op,
			Risk:            n.Risk,
			PrevContentHash: prevHash,
			NextContentHash: n.ContentHash,
		}

		isMutating := n.Risk == "mutate" || n.Risk == "danger"
		priorSucceeded := hadTrace && (tr.Status == "completed" || tr.Status == "reused" || tr.Status == "idempotent_reused")
		sameHash := hadPrev && prevN.ContentHash == n.ContentHash

		if depsValid && sameHash && priorSucceeded {
			np.Action = ActionPreserved
			np.Reason = "upstream dependencies preserved and content_hash matches completed trace"
			plan.PreservedCount++
			plan.PreservedOutputs[n.ID] = tr.Output
		} else if isMutating && ((hadTrace && tr.Dispatched) || !sameHash) {
			np.Action = ActionBlockedEffect
			np.Reason = fmt.Sprintf("mutating/danger operation (%s) requires explicit approval to replay", n.Symbol)
			plan.BlockedCount++
		} else if !depsValid && sameHash {
			np.Action = ActionRecheck
			np.Reason = "content_hash matches but upstream dependency invalidated"
			plan.RecheckCount++
		} else {
			np.Action = ActionRedo
			if !hadPrev {
				np.Reason = "new operation added to graph"
			} else if !sameHash {
				np.Reason = "content_hash changed"
			} else {
				np.Reason = "prior execution did not complete"
			}
			plan.RedoCount++
		}

		nodeAction[n.ID] = np.Action
		plan.Nodes = append(plan.Nodes, np)
	}

	return plan, nil
}

// Execute re-runs only unpreserved nodes from nextMod, reusing preserved outputs safely.
func Execute(ctx context.Context, nextMod *ir.IRModule, graphName string, params map[string]any, plan *ReplayPlan, opts runtime.Options, allowBlocked bool) (*runtime.ExecutionResult, error) {
	if plan == nil {
		return nil, errors.New("nil replay plan")
	}
	if plan.BlockedCount > 0 && !allowBlocked {
		return nil, fmt.Errorf("replay refused: %d blocked side-effect node(s) require explicit --approve", plan.BlockedCount)
	}
	opts.PresetOutputs = plan.PreservedOutputs
	if allowBlocked {
		opts.AutoApprove = true
	}
	return runtime.Run(ctx, nextMod, graphName, params, opts)
}

func findGraph(mod *ir.IRModule, name string) *ir.IRGraph {
	for i := range mod.Graphs {
		if mod.Graphs[i].Name == name {
			return &mod.Graphs[i]
		}
	}
	if name == "" && len(mod.Graphs) > 0 {
		return &mod.Graphs[0]
	}
	return nil
}
