package blackbox

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const BundleFormat = "dyadic.blackbox.bundle/1"

type RunMeta struct {
	ID        string `json:"id"`
	TenantRef string `json:"tenant_ref"`
}

type KeyEntry struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
}

type BundleEvent struct {
	Seq       int    `json:"seq"`
	Hash      string `json:"hash"`
	Canonical string `json:"canonical"`
}

type Checkpoint struct {
	TenantSeq int    `json:"tenant_seq"`
	KeyID     string `json:"key_id"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
	Hash      string `json:"hash"`
}

type ContentItem struct {
	Ref   string `json:"ref"`
	Salt  string `json:"salt"`
	Value any    `json:"value"`
}

type HeadRef struct {
	Seq  int    `json:"seq"`
	Hash string `json:"hash"`
}

type BundleManifest struct {
	Head HeadRef `json:"head"`
}

type Bundle struct {
	Format      string         `json:"format"`
	Run         RunMeta        `json:"run"`
	Keys        []KeyEntry     `json:"keys"`
	Events      []BundleEvent  `json:"events"`
	Checkpoints []Checkpoint   `json:"checkpoints"`
	TenantChain []Checkpoint   `json:"tenant_chain"`
	Content     []ContentItem  `json:"content"`
	Manifest    BundleManifest `json:"manifest"`
}

type EventInput struct {
	ID        string
	Type      string
	Status    string
	Name      string
	Basis     string
	Origin    string
	Trace     string
	Span      string
	Parent    string
	Agent     string
	Actor     string
	Attrs     map[string]any
	Content   map[string]any
	Simulated bool
}

type Recorder struct {
	mu          sync.Mutex
	runID       string
	tenant      string
	traceID     string
	keyID       string
	pub         ed25519.PublicKey
	priv        ed25519.PrivateKey
	seq         int
	prevHash    string
	events      []BundleEvent
	checkpoints []Checkpoint
	content     []ContentItem
	clockSeq    int64
}

func GenesisHash(runID string) string {
	return sha256Hex([]byte("dyadic.blackbox.genesis/1:" + runID))
}

func KeyIDForPublicKey(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "bbk_" + hex.EncodeToString(sum[:8])
}

// NewRecorder creates an Ed25519-backed recorder seeded cleanly with the run genesis hash.
func NewRecorder(runID, tenant string) (*Recorder, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate signing key: %w", err)
	}
	if tenant == "" {
		tenant = "local"
	}
	return &Recorder{
		runID:       runID,
		tenant:      tenant,
		traceID:     "tr_" + runID,
		keyID:       KeyIDForPublicKey(pub),
		pub:         pub,
		priv:        priv,
		prevHash:    GenesisHash(runID),
		events:      make([]BundleEvent, 0),
		checkpoints: make([]Checkpoint, 0),
		content:     make([]ContentItem, 0),
	}, nil
}

// Record appends one canonical event and returns its sequence number and SHA-256 hash.
func (r *Recorder) Record(in EventInput) (int, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.seq++
	r.clockSeq++
	now := time.Now().UTC().Format(time.RFC3339Nano)

	basis := in.Basis
	if basis == "" {
		basis = "observed"
	}
	origin := in.Origin
	if origin == "" {
		origin = "dyadic.runtime"
	}
	trace := in.Trace
	if trace == "" {
		trace = r.traceID
	}
	span := in.Span
	if span == "" {
		span = fmt.Sprintf("sp_%d", r.seq)
	}
	actor := in.Actor
	if actor == "" {
		actor = "runtime"
	}
	evID := in.ID
	if evID == "" {
		evID = fmt.Sprintf("ev_%06d", r.seq)
	}
	attrs := in.Attrs
	if attrs == nil {
		attrs = map[string]any{}
	}

	commits := make([]any, 0, len(in.Content))
	for ref, val := range in.Content {
		saltBytes := make([]byte, 16)
		if _, err := rand.Read(saltBytes); err != nil {
			return 0, "", fmt.Errorf("salt generation failed: %w", err)
		}
		saltB64 := base64.StdEncoding.EncodeToString(saltBytes)
		commitHex, err := computeCommitment(saltBytes, val)
		if err != nil {
			return 0, "", err
		}
		commits = append(commits, map[string]any{
			"ref":    ref,
			"commit": commitHex,
		})
		r.content = append(r.content, ContentItem{
			Ref:   ref,
			Salt:  saltB64,
			Value: val,
		})
	}

	env := map[string]any{
		"v":         1,
		"run":       r.runID,
		"tenant":    r.tenant,
		"seq":       r.seq,
		"prev":      r.prevHash,
		"id":        evID,
		"type":      in.Type,
		"status":    in.Status,
		"name":      in.Name,
		"basis":     basis,
		"origin":    origin,
		"trace":     trace,
		"span":      span,
		"parent":    in.Parent,
		"agent":     in.Agent,
		"actor":     actor,
		"at":        now,
		"recorded":  now,
		"clock":     r.clockSeq,
		"attrs":     attrs,
		"content":   commits,
		"simulated": in.Simulated,
	}

	canonical, err := CanonicalString(env)
	if err != nil {
		return 0, "", fmt.Errorf("canonicalize event %s: %w", evID, err)
	}
	hash := sha256Hex([]byte(canonical))
	r.events = append(r.events, BundleEvent{
		Seq:       r.seq,
		Hash:      hash,
		Canonical: canonical,
	})
	r.prevHash = hash
	return r.seq, hash, nil
}

// SealCheckpoint signs an Ed25519 checkpoint anchored at the current stream head.
func (r *Recorder) SealCheckpoint() (Checkpoint, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.events) == 0 {
		return Checkpoint{}, errors.New("cannot sign checkpoint for empty event log")
	}
	tenantSeq := len(r.checkpoints) + 1
	prevCPHash := ""
	if len(r.checkpoints) > 0 {
		prevCPHash = r.checkpoints[len(r.checkpoints)-1].Hash
	}

	payloadObj := map[string]any{
		"head":       r.prevHash,
		"issued_at":  time.Now().UTC().Format(time.RFC3339Nano),
		"kind":       "run",
		"prev":       prevCPHash,
		"run":        r.runID,
		"seq":        r.seq,
		"tenant":     r.tenant,
		"tenant_seq": tenantSeq,
	}
	payloadText, err := CanonicalString(payloadObj)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("canonicalize checkpoint: %w", err)
	}
	sig := ed25519.Sign(r.priv, []byte(payloadText))
	cp := Checkpoint{
		TenantSeq: tenantSeq,
		KeyID:     r.keyID,
		Payload:   payloadText,
		Signature: base64.StdEncoding.EncodeToString(sig),
		Hash:      sha256Hex([]byte(payloadText)),
	}
	r.checkpoints = append(r.checkpoints, cp)
	return cp, nil
}

// Export returns the standalone verifiable dyadic.blackbox.bundle/1 structure.
func (r *Recorder) Export() (*Bundle, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	head := HeadRef{Seq: r.seq, Hash: r.prevHash}
	if len(r.events) == 0 {
		head = HeadRef{Seq: 0, Hash: ""}
	}

	events := append([]BundleEvent(nil), r.events...)
	checkpoints := append([]Checkpoint(nil), r.checkpoints...)
	content := append([]ContentItem(nil), r.content...)

	return &Bundle{
		Format: BundleFormat,
		Run:    RunMeta{ID: r.runID, TenantRef: r.tenant},
		Keys: []KeyEntry{{
			KeyID:     r.keyID,
			PublicKey: base64.StdEncoding.EncodeToString(r.pub),
		}},
		Events:      events,
		Checkpoints: checkpoints,
		TenantChain: []Checkpoint{},
		Content:     content,
		Manifest:    BundleManifest{Head: head},
	}, nil
}

// VerifyBundle cryptographically checks chain continuity, canonical hashes, commitments, and Ed25519 signatures.
func VerifyBundle(b *Bundle) error {
	if b == nil {
		return errors.New("nil blackbox bundle")
	}
	if b.Format != BundleFormat {
		return fmt.Errorf("unexpected bundle format %q (expected %q)", b.Format, BundleFormat)
	}
	if b.Run.ID == "" {
		return errors.New("missing run id")
	}
	if len(b.Events) == 0 {
		return errors.New("bundle contains no events")
	}

	keys := make(map[string]ed25519.PublicKey, len(b.Keys))
	for _, k := range b.Keys {
		raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return fmt.Errorf("invalid public key %q", k.KeyID)
		}
		keys[k.KeyID] = ed25519.PublicKey(raw)
	}

	contentByRef := make(map[string]ContentItem, len(b.Content))
	for _, c := range b.Content {
		contentByRef[c.Ref] = c
	}

	expectedPrev := GenesisHash(b.Run.ID)
	hashesBySeq := make(map[int]string, len(b.Events))

	for i, ev := range b.Events {
		wantSeq := i + 1
		if ev.Seq != wantSeq {
			return fmt.Errorf("event sequence gap at index %d: got seq %d, want %d", i, ev.Seq, wantSeq)
		}
		if sha256Hex([]byte(ev.Canonical)) != ev.Hash {
			return fmt.Errorf("event %d hash mismatch", ev.Seq)
		}

		dec := json.NewDecoder(strings.NewReader(ev.Canonical))
		dec.UseNumber()
		var parsed map[string]any
		if err := dec.Decode(&parsed); err != nil {
			return fmt.Errorf("event %d invalid JSON: %w", ev.Seq, err)
		}

		canonicalCheck, err := CanonicalString(parsed)
		if err != nil {
			return fmt.Errorf("event %d canonicalization failed: %w", ev.Seq, err)
		}
		if canonicalCheck != ev.Canonical {
			return fmt.Errorf("event %d is not RFC 8785 canonical", ev.Seq)
		}
		if parsed["run"] != b.Run.ID {
			return fmt.Errorf("event %d run id mismatch", ev.Seq)
		}
		if parsed["prev"] != expectedPrev {
			return fmt.Errorf("event %d prev hash mismatch: got %v, expected %s", ev.Seq, parsed["prev"], expectedPrev)
		}

		if commitList, ok := parsed["content"].([]any); ok {
			for _, rawCommit := range commitList {
				cm, ok := rawCommit.(map[string]any)
				if !ok {
					continue
				}
				ref, _ := cm["ref"].(string)
				commit, _ := cm["commit"].(string)
				item, exists := contentByRef[ref]
				if !exists {
					return fmt.Errorf("event %d references missing content ref %q", ev.Seq, ref)
				}
				saltBytes, err := base64.StdEncoding.DecodeString(item.Salt)
				if err != nil {
					return fmt.Errorf("content ref %q invalid base64 salt: %w", ref, err)
				}
				wantCommit, err := computeCommitment(saltBytes, item.Value)
				if err != nil || wantCommit != commit {
					return fmt.Errorf("content ref %q commitment verification failed", ref)
				}
			}
		}

		hashesBySeq[ev.Seq] = ev.Hash
		expectedPrev = ev.Hash
	}

	last := b.Events[len(b.Events)-1]
	if b.Manifest.Head.Seq != last.Seq || b.Manifest.Head.Hash != last.Hash {
		return fmt.Errorf("manifest head (%d, %s) disagrees with stream head (%d, %s)",
			b.Manifest.Head.Seq, b.Manifest.Head.Hash, last.Seq, last.Hash)
	}

	if len(b.Checkpoints) == 0 {
		return errors.New("bundle contains no signed checkpoints")
	}

	var maxSealed int
	for i, cp := range b.Checkpoints {
		if sha256Hex([]byte(cp.Payload)) != cp.Hash {
			return fmt.Errorf("checkpoint %d payload hash mismatch", i)
		}
		pub, ok := keys[cp.KeyID]
		if !ok {
			return fmt.Errorf("checkpoint %d references unknown key_id %q", i, cp.KeyID)
		}
		sigBytes, err := base64.StdEncoding.DecodeString(cp.Signature)
		if err != nil || !ed25519.Verify(pub, []byte(cp.Payload), sigBytes) {
			return fmt.Errorf("checkpoint %d signature verification failed", i)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(cp.Payload), &payload); err != nil {
			return fmt.Errorf("checkpoint %d payload JSON error: %w", i, err)
		}
		if payload["kind"] != "run" || payload["run"] != b.Run.ID {
			return fmt.Errorf("checkpoint %d metadata mismatch", i)
		}
		seqNum, ok := payload["seq"].(float64)
		if !ok {
			return fmt.Errorf("checkpoint %d missing seq", i)
		}
		seq := int(seqNum)
		if hashesBySeq[seq] != payload["head"] {
			return fmt.Errorf("checkpoint %d head does not match event %d hash", i, seq)
		}
		if seq > maxSealed {
			maxSealed = seq
		}
	}
	if maxSealed < last.Seq {
		return fmt.Errorf("latest checkpoint seals seq %d before stream head %d", maxSealed, last.Seq)
	}
	return nil
}

func computeCommitment(salt []byte, value any) (string, error) {
	canonVal, err := Canonicalize(value)
	if err != nil {
		return "", fmt.Errorf("canonicalize commitment payload: %w", err)
	}
	h := sha256.New()
	h.Write([]byte("dyadic.blackbox.commit/1\x00"))
	h.Write(salt)
	h.Write(canonVal)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
