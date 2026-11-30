package project

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtensionTaxonomyAndReservedDyl(t *testing.T) {
	cases := map[string]FileKind{
		"main.dy":     KindSource,
		"types.dyt":   KindTypes,
		"flow.dyw":    KindWorkflow,
		"skill.dyp":   KindPackage,
		"policy.dys":  KindSystem,
		"out.dyc":     KindCompiled,
		"legacy.dyl":  KindReservedLib,
		"dyadic.toml": KindManifest,
		"dyadic.lock": KindLockfile,
		"notes.txt":   KindUnknown,
	}
	for name, want := range cases {
		if got := ClassifyPath(name); got != want {
			t.Fatalf("ClassifyPath(%q) = %q, want %q", name, got, want)
		}
	}
	if _, err := ValidateExtension("lib.dyl"); err == nil || !strings.Contains(err.Error(), "ADR-0002") {
		t.Fatalf("expected ADR-0002 diagnostic for .dyl, got %v", err)
	}
}

func TestManifestLockfileAndDiscoveryOrder(t *testing.T) {
	dir := t.TempDir()
	tomlBody := `[package]
name = "sample"
version = "0.2.0"
entrypoint = "main.dy"

[build]
out_dir = "dist"
strict = true
max_nodes = 32
`
	if err := os.WriteFile(filepath.Join(dir, "dyadic.toml"), []byte(tomlBody), 0o644); err != nil {
		t.Fatal(err)
	}
	lock := &Lockfile{
		Schema: 1,
		Packages: []LockEntry{{
			Name:    "std.web",
			Version: "0.1.0",
			SHA256:  "abc123",
			Caps:    []string{"WebRead"},
		}},
	}
	if err := os.WriteFile(filepath.Join(dir, "dyadic.lock"), []byte(RenderLockfile(lock)), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"workflow.dyw", "main.dy", "policy.dys", "contracts.dyt", "search.dyp"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("module test\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	ws, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ws.Manifest.Package.Name != "sample" || ws.Manifest.Build.MaxNodes != 32 {
		t.Fatalf("unexpected manifest: %+v", ws.Manifest)
	}
	if ws.Lockfile == nil || len(ws.Lockfile.Packages) != 1 || ws.Lockfile.Packages[0].Caps[0] != "WebRead" {
		t.Fatalf("unexpected lockfile: %+v", ws.Lockfile)
	}
	wantOrder := []FileKind{KindTypes, KindSystem, KindPackage, KindSource, KindWorkflow}
	if len(ws.Files) != len(wantOrder) {
		t.Fatalf("expected %d files, got %d", len(wantOrder), len(ws.Files))
	}
	for i, k := range wantOrder {
		if ws.Files[i].Kind != k {
			t.Fatalf("file[%d] kind = %s, want %s", i, ws.Files[i].Kind, k)
		}
	}
}
