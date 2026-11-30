package runtime

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// LedgerEntry stores one durable idempotency record for a completed graph node.
type LedgerEntry struct {
	Key        string `json:"key"`
	NodeID     string `json:"node_id"`
	NodeHash   string `json:"node_hash"`
	Symbol     string `json:"symbol"`
	Output     any    `json:"output,omitempty"`
	RecordedAt string `json:"recorded_at"`
}

// IdempotencyLedger prevents duplicate execution of committed nodes across crashes
// or retried workflow invocations sharing an idempotency cursor key.
type IdempotencyLedger struct {
	mu      sync.Mutex
	path    string
	entries map[string]LedgerEntry
}

type ledgerDisk struct {
	Entries map[string]LedgerEntry `json:"entries"`
}

// LoadLedger opens or creates an idempotency ledger backed by path.
func LoadLedger(path string) (*IdempotencyLedger, error) {
	if path == "" {
		return nil, nil
	}
	l := &IdempotencyLedger{
		path:    path,
		entries: make(map[string]LedgerEntry),
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return l, nil
		}
		return nil, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return l, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var disk ledgerDisk
	if err := dec.Decode(&disk); err != nil {
		return nil, err
	}
	for k, e := range disk.Entries {
		e.Output = normalizeLedgerValue(e.Output)
		l.entries[k] = e
	}
	return l, nil
}

// Lookup returns a cached node output recorded for cursorKey and nodeHash.
func (l *IdempotencyLedger) Lookup(cursorKey, nodeHash string) (any, bool) {
	if l == nil || nodeHash == "" {
		return nil, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[cursorKey+"::"+nodeHash]
	if !ok {
		return nil, false
	}
	return e.Output, true
}

// Record stores a completed node result under cursorKey and nodeHash atomically.
func (l *IdempotencyLedger) Record(cursorKey, nodeID, nodeHash, symbol string, output any) error {
	if l == nil || nodeHash == "" {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	key := cursorKey + "::" + nodeHash
	l.entries[key] = LedgerEntry{
		Key:        cursorKey,
		NodeID:     nodeID,
		NodeHash:   nodeHash,
		Symbol:     symbol,
		Output:     output,
		RecordedAt: time.Now().UTC().Format(time.RFC3339),
	}

	if err := os.MkdirAll(filepath.Dir(l.path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(ledgerDisk{Entries: l.entries}, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(l.path), ".dyadic-ledger-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, l.path)
}

func normalizeLedgerValue(v any) any {
	switch x := v.(type) {
	case json.Number:
		s := x.String()
		if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
			return iv
		}
		if fv, err := strconv.ParseFloat(s, 64); err == nil {
			return fv
		}
		return s
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = normalizeLedgerValue(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeLedgerValue(val)
		}
		return out
	default:
		return v
	}
}
