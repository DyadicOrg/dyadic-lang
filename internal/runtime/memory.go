package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

type MemoryEntry struct {
	Scope          string `json:"scope"`
	Key            string `json:"key"`
	Value          string `json:"value"`
	WrittenByNode  string `json:"written_by_node"`
	ProvenanceHash string `json:"provenance_hash"`
	UpdatedAt      string `json:"updated_at"`
}

// MemoryStore provides scoped persistent memory (user | project | run) with provenance tracking.
type MemoryStore struct {
	mu      sync.RWMutex
	path    string
	entries map[string]MemoryEntry
}

func NewMemoryStore(persistPath string) (*MemoryStore, error) {
	ms := &MemoryStore{
		path:    persistPath,
		entries: make(map[string]MemoryEntry),
	}
	if persistPath != "" {
		if raw, err := os.ReadFile(persistPath); err == nil {
			var list []MemoryEntry
			if err := json.Unmarshal(raw, &list); err != nil {
				return nil, fmt.Errorf("load memory store %s: %w", persistPath, err)
			}
			for _, e := range list {
				ms.entries[memoryMapKey(e.Scope, e.Key)] = e
			}
		}
	}
	return ms, nil
}

func memoryMapKey(scope, key string) string {
	return scope + "\x00" + key
}

func validMemoryScope(scope string) bool {
	return scope == "user" || scope == "project" || scope == "run"
}

func (m *MemoryStore) Read(scope, key string) (string, bool, error) {
	if !validMemoryScope(scope) {
		return "", false, fmt.Errorf("invalid memory scope %q (expected user, project, or run)", scope)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	e, ok := m.entries[memoryMapKey(scope, key)]
	if !ok {
		return "", false, nil
	}
	return e.Value, true, nil
}

func (m *MemoryStore) List(scope string) ([]any, error) {
	if !validMemoryScope(scope) {
		return nil, fmt.Errorf("invalid memory scope %q (expected user, project, or run)", scope)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	keys := make([]string, 0)
	for _, e := range m.entries {
		if e.Scope == scope {
			keys = append(keys, e.Key)
		}
	}
	sort.Strings(keys)
	out := make([]any, len(keys))
	for i, k := range keys {
		out[i] = k
	}
	return out, nil
}

func (m *MemoryStore) Write(scope, key, value, nodeID, sourceHash string) error {
	if !validMemoryScope(scope) {
		return fmt.Errorf("invalid memory scope %q (expected user, project, or run)", scope)
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	h := sha256.Sum256([]byte(scope + "\x00" + key + "\x00" + value + "\x00" + sourceHash))
	entry := MemoryEntry{
		Scope:          scope,
		Key:            key,
		Value:          value,
		WrittenByNode:  nodeID,
		ProvenanceHash: hex.EncodeToString(h[:]),
		UpdatedAt:      time.Now().UTC().Format(time.RFC3339),
	}
	m.entries[memoryMapKey(scope, key)] = entry
	return m.saveLocked()
}

func (m *MemoryStore) Snapshot() []MemoryEntry {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]MemoryEntry, 0, len(m.entries))
	for _, e := range m.entries {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Scope != out[j].Scope {
			return out[i].Scope < out[j].Scope
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func (m *MemoryStore) saveLocked() error {
	if m.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o755); err != nil {
		return err
	}
	list := make([]MemoryEntry, 0, len(m.entries))
	for _, e := range m.entries {
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool {
		return memoryMapKey(list[i].Scope, list[i].Key) < memoryMapKey(list[j].Scope, list[j].Key)
	})
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(m.path, raw, 0o644)
}
