package blackbox

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCanonicalRFC8785(t *testing.T) {
	input := map[string]any{
		"b":          1.0,
		"a":          "hello\nworld<>&",
		"\u20ac":     "euro",
		"\U0001f600": "astral",
		"negZero":    -0.0,
		"small":      0.000001,
		"tiny":       1e-7,
	}
	got, err := CanonicalString(input)
	if err != nil {
		t.Fatalf("canonicalize failed: %v", err)
	}
	// Verify UTF-16 key ordering: "\u20ac" (0x20ac) < "a" (0x0061)? Wait: 0x0061 < 0x20ac < 0xd83d (surrogate for U+1F600).
	// Wait: '\u20ac' is 0x20ac; '\U0001f600' starts with 0xd83d which is < 0x20ac? No, 0x20ac < 0xd83d!
	want := `{"a":"hello\nworld<>&","b":1,"negZero":0,"small":0.000001,"tiny":1e-7,"€":"euro","😀":"astral"}`
	if got != want {
		t.Fatalf("canonical mismatch:\ngot:  %s\nwant: %s", got, want)
	}
}

func TestRecorderVerifyAndTamperDetection(t *testing.T) {
	rec, err := NewRecorder("run_test_001", "tenant_alpha")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	if _, _, err := rec.Record(EventInput{
		Type:   "run.started",
		Status: "ok",
		Name:   "audit",
		Attrs:  map[string]any{"mode": "enforce"},
	}); err != nil {
		t.Fatalf("Record start: %v", err)
	}
	if _, _, err := rec.Record(EventInput{
		Type:    "node.completed",
		Status:  "ok",
		Name:    "fetch",
		Content: map[string]any{"output_fetch": map[string]any{"summary": "verified"}},
	}); err != nil {
		t.Fatalf("Record node: %v", err)
	}
	if _, _, err := rec.Record(EventInput{
		Type:   "run.completed",
		Status: "ok",
		Name:   "audit",
	}); err != nil {
		t.Fatalf("Record completed: %v", err)
	}
	if _, err := rec.SealCheckpoint(); err != nil {
		t.Fatalf("SealCheckpoint: %v", err)
	}

	bundle, err := rec.Export()
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if err := VerifyBundle(bundle); err != nil {
		t.Fatalf("VerifyBundle failed: %v", err)
	}

	// Tamper content item value -> commitment check must catch it.
	tampered := *bundle
	tamperedContent := append([]ContentItem(nil), bundle.Content...)
	tamperedContent[0].Value = map[string]any{"summary": "forged"}
	tampered.Content = tamperedContent
	if err := VerifyBundle(&tampered); err == nil || !strings.Contains(err.Error(), "commitment") {
		t.Fatalf("expected commitment error after content tamper, got %v", err)
	}

	// Tamper canonical event -> hash check must catch it.
	tamperedEv := *bundle
	tamperedEvents := append([]BundleEvent(nil), bundle.Events...)
	tamperedEvents[0].Canonical = strings.ReplaceAll(tamperedEvents[0].Canonical, "enforce", "bypass")
	tamperedEv.Events = tamperedEvents
	if err := VerifyBundle(&tamperedEv); err == nil {
		t.Fatal("expected error after canonical tamper")
	}
}

func TestPythonStandaloneVerifierParity(t *testing.T) {
	pyVerifier := os.Getenv("DYADIC_BLACKBOX_REF_VERIFIER")
	if pyVerifier == "" {
		t.Skip("DYADIC_BLACKBOX_REF_VERIFIER not set")
	}
	if _, err := os.Stat(pyVerifier); err != nil {
		t.Skip("reference standalone verifier not present")
	}
	pyExe, err := exec.LookPath("python")
	if err != nil {
		t.Skip("python executable not found on PATH")
	}

	rec, err := NewRecorder("run_interop_001", "local")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	_, _, _ = rec.Record(EventInput{
		Type:   "run.started",
		Status: "ok",
		Name:   "research_audit",
	})
	_, _, _ = rec.Record(EventInput{
		Type:    "node.completed",
		Status:  "ok",
		Name:    "fetch_docs",
		Content: map[string]any{"c_1": "clean payload"},
	})
	_, _, _ = rec.Record(EventInput{
		Type:   "run.completed",
		Status: "ok",
		Name:   "research_audit",
	})
	if _, err := rec.SealCheckpoint(); err != nil {
		t.Fatalf("SealCheckpoint: %v", err)
	}
	bundle, err := rec.Export()
	if err != nil {
		t.Fatalf("Export: %v", err)
	}

	tmpPath := filepath.Join(t.TempDir(), "bundle.json")
	raw, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if err := os.WriteFile(tmpPath, raw, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	cmd := exec.Command(pyExe, pyVerifier, tmpPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Dyadic standalone_verify.py rejected Go bundle: %v\noutput:\n%s", err, string(out))
	}
	t.Logf("standalone_verify.py output:\n%s", strings.TrimSpace(string(out)))
}
