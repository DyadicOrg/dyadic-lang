package runtime

import (
	"context"
	"fmt"
	"sync"

	"github.com/DyadicOrg/dyadic-lang/internal/ir"
)

type BudgetUsage struct {
	CallsUsed   int     `json:"calls_used"`
	NodesUsed   int     `json:"nodes_used"`
	CostUsedUSD float64 `json:"cost_used_usd"`
}

// BudgetTracker enforces call, node, cost, and concurrency bounds across a workflow and its agents.
type BudgetTracker struct {
	mu          sync.Mutex
	spec        ir.IRBudget
	callsUsed   int
	nodesUsed   int
	costUsedUSD float64
	sem         chan struct{}
}

func NewBudgetTracker(spec ir.IRBudget) *BudgetTracker {
	conc := spec.Concurrency
	if conc <= 0 {
		conc = 4
	}
	return &BudgetTracker{
		spec: spec,
		sem:  make(chan struct{}, conc),
	}
}

func (b *BudgetTracker) AcquireSlot(ctx context.Context) error {
	select {
	case b.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (b *BudgetTracker) ReleaseSlot() {
	select {
	case <-b.sem:
	default:
	}
}

func (b *BudgetTracker) ConsumeNode(isEffectCall bool, estCost float64) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.spec.Nodes > 0 && b.nodesUsed+1 > b.spec.Nodes {
		return fmt.Errorf("node budget exceeded (%d/%d)", b.nodesUsed+1, b.spec.Nodes)
	}
	if isEffectCall && b.spec.Calls > 0 && b.callsUsed+1 > b.spec.Calls {
		return fmt.Errorf("call budget exceeded (%d/%d)", b.callsUsed+1, b.spec.Calls)
	}
	if b.spec.HasCost && b.costUsedUSD+estCost > b.spec.CostUSD+1e-9 {
		return fmt.Errorf("cost budget exceeded (%.4f USD > %.4f USD)", b.costUsedUSD+estCost, b.spec.CostUSD)
	}
	b.nodesUsed++
	if isEffectCall {
		b.callsUsed++
	}
	b.costUsedUSD += estCost
	return nil
}

func (b *BudgetTracker) Usage() BudgetUsage {
	b.mu.Lock()
	defer b.mu.Unlock()
	return BudgetUsage{
		CallsUsed:   b.callsUsed,
		NodesUsed:   b.nodesUsed,
		CostUsedUSD: b.costUsedUSD,
	}
}
