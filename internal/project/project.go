// Package project classifies Dyadic source files and parses dyadic.toml / dyadic.lock.
package project

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type FileKind string

const (
	KindSource      FileKind = "source"
	KindTypes       FileKind = "types"
	KindWorkflow    FileKind = "workflow"
	KindPackage     FileKind = "package"
	KindSystem      FileKind = "system"
	KindCompiled    FileKind = "compiled"
	KindReservedLib FileKind = "reserved_lib"
	KindManifest    FileKind = "manifest"
	KindLockfile    FileKind = "lockfile"
	KindUnknown     FileKind = "unknown"
)

var Extensions = map[string]FileKind{
	".dy":  KindSource,
	".dyt": KindTypes,
	".dyw": KindWorkflow,
	".dyp": KindPackage,
	".dys": KindSystem,
	".dyc": KindCompiled,
	".dyl": KindReservedLib,
}

type PackageMeta struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Entrypoint string `json:"entrypoint"`
	License    string `json:"license"`
}

type BuildConfig struct {
	Target   string `json:"target"`
	OutDir   string `json:"out_dir"`
	Strict   bool   `json:"strict"`
	MaxNodes int    `json:"max_nodes"`
}

type DependencySpec struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	Rev    string `json:"rev"`
}

type Manifest struct {
	Path         string                    `json:"path"`
	Package      PackageMeta               `json:"package"`
	Build        BuildConfig               `json:"build"`
	Dependencies map[string]DependencySpec `json:"dependencies"`
}

type LockEntry struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Source  string   `json:"source"`
	Rev     string   `json:"rev"`
	SHA256  string   `json:"sha256"`
	Caps    []string `json:"capabilities,omitempty"`
}

type Lockfile struct {
	Schema   int         `json:"schema"`
	Packages []LockEntry `json:"packages"`
}

type SourceFile struct {
	Path    string
	RelPath string
	Kind    FileKind
	Content string
	SHA256  string
}

type Workspace struct {
	Root     string
	Manifest Manifest
	Lockfile *Lockfile
	Files    []SourceFile
}

// ClassifyPath determines the Dyadic role of a file path.
func ClassifyPath(path string) FileKind {
	base := filepath.Base(path)
	switch base {
	case "dyadic.toml":
		return KindManifest
	case "dyadic.lock":
		return KindLockfile
	}
	if kind, ok := Extensions[strings.ToLower(filepath.Ext(base))]; ok {
		return kind
	}
	return KindUnknown
}

// ValidateExtension rejects unsupported extensions and reserved .dyl artifacts cleanly.
func ValidateExtension(path string) (FileKind, error) {
	kind := ClassifyPath(path)
	switch kind {
	case KindReservedLib:
		return kind, fmt.Errorf("%s: .dyl is reserved for future native library linking; compiled IR libraries and programs use .dyc (see ADR-0002)", path)
	case KindUnknown:
		return kind, fmt.Errorf("%s: unrecognized Dyadic extension (expected .dy, .dyt, .dyw, .dyp, .dys, or .dyc)", path)
	default:
		return kind, nil
	}
}

// Load discovers source units from either a single file or a project directory.
func Load(target string) (*Workspace, error) {
	abs, err := filepath.Abs(target)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		kind, err := ValidateExtension(abs)
		if err != nil {
			return nil, err
		}
		if kind == KindCompiled || kind == KindManifest || kind == KindLockfile {
			return nil, fmt.Errorf("%s: expected a Dyadic source file", target)
		}
		raw, err := os.ReadFile(abs)
		if err != nil {
			return nil, err
		}
		dir := filepath.Dir(abs)
		sum := sha256Hex(raw)
		ws := &Workspace{
			Root: dir,
			Manifest: Manifest{
				Package: PackageMeta{
					Name:       strings.TrimSuffix(filepath.Base(abs), filepath.Ext(abs)),
					Version:    "0.1.0",
					Entrypoint: filepath.Base(abs),
				},
				Build: BuildConfig{Target: "ir", OutDir: "build", Strict: true, MaxNodes: 64},
			},
			Files: []SourceFile{{
				Path:    abs,
				RelPath: filepath.Base(abs),
				Kind:    kind,
				Content: strings.ReplaceAll(string(raw), "\r\n", "\n"),
				SHA256:  sum,
			}},
		}
		return ws, nil
	}

	ws := &Workspace{
		Root: abs,
		Manifest: Manifest{
			Build:        BuildConfig{Target: "ir", OutDir: "build", Strict: true, MaxNodes: 64},
			Dependencies: map[string]DependencySpec{},
		},
	}
	manifestPath := filepath.Join(abs, "dyadic.toml")
	if _, err := os.Stat(manifestPath); err == nil {
		m, err := ParseManifest(manifestPath)
		if err != nil {
			return nil, err
		}
		ws.Manifest = *m
	} else {
		ws.Manifest.Package = PackageMeta{Name: filepath.Base(abs), Version: "0.1.0"}
	}

	lockPath := filepath.Join(abs, "dyadic.lock")
	if _, err := os.Stat(lockPath); err == nil {
		lock, err := ParseLockfile(lockPath)
		if err != nil {
			return nil, err
		}
		ws.Lockfile = lock
	}

	err = filepath.WalkDir(abs, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "build" || name == "dist" || name == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		kind := ClassifyPath(p)
		if kind == KindReservedLib {
			return fmt.Errorf("%s: .dyl is reserved for future native linking; use .dyc (see ADR-0002)", p)
		}
		switch kind {
		case KindSource, KindTypes, KindWorkflow, KindPackage, KindSystem:
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(abs, p)
			if err != nil {
				return err
			}
			ws.Files = append(ws.Files, SourceFile{
				Path:    p,
				RelPath: filepath.ToSlash(rel),
				Kind:    kind,
				Content: strings.ReplaceAll(string(raw), "\r\n", "\n"),
				SHA256:  sha256Hex(raw),
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(ws.Files, func(i, j int) bool {
		return orderWeight(ws.Files[i].Kind) < orderWeight(ws.Files[j].Kind) ||
			(orderWeight(ws.Files[i].Kind) == orderWeight(ws.Files[j].Kind) && ws.Files[i].RelPath < ws.Files[j].RelPath)
	})
	if len(ws.Files) == 0 {
		return nil, fmt.Errorf("%s: no Dyadic source files found", abs)
	}
	return ws, nil
}

func orderWeight(k FileKind) int {
	switch k {
	case KindTypes:
		return 0
	case KindSystem:
		return 1
	case KindPackage:
		return 2
	case KindSource:
		return 3
	case KindWorkflow:
		return 4
	default:
		return 5
	}
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ParseManifest reads a dyadic.toml file using a deterministic TOML subset parser.
func ParseManifest(path string) (*Manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	m := &Manifest{
		Path: path,
		Build: BuildConfig{
			Target:   "ir",
			OutDir:   "build",
			Strict:   true,
			MaxNodes: 64,
		},
		Dependencies: map[string]DependencySpec{},
	}
	section := ""
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	for idx, line := range lines {
		clean := stripTomlComment(line)
		clean = strings.TrimSpace(clean)
		if clean == "" {
			continue
		}
		if strings.HasPrefix(clean, "[") && strings.HasSuffix(clean, "]") {
			section = strings.TrimSpace(clean[1 : len(clean)-1])
			continue
		}
		key, val, ok := strings.Cut(clean, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: expected key = value in dyadic.toml", path, idx+1)
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch section {
		case "package":
			strVal, err := unquoteToml(val)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, idx+1, err)
			}
			switch key {
			case "name":
				m.Package.Name = strVal
			case "version":
				m.Package.Version = strVal
			case "entrypoint":
				m.Package.Entrypoint = strVal
			case "license":
				m.Package.License = strVal
			default:
				return nil, fmt.Errorf("%s:%d: unknown [package] field %q", path, idx+1, key)
			}
		case "build":
			switch key {
			case "target":
				s, err := unquoteToml(val)
				if err != nil {
					return nil, fmt.Errorf("%s:%d: %w", path, idx+1, err)
				}
				m.Build.Target = s
			case "out_dir":
				s, err := unquoteToml(val)
				if err != nil {
					return nil, fmt.Errorf("%s:%d: %w", path, idx+1, err)
				}
				m.Build.OutDir = s
			case "strict":
				b, err := strconv.ParseBool(val)
				if err != nil {
					return nil, fmt.Errorf("%s:%d: invalid boolean %q", path, idx+1, val)
				}
				m.Build.Strict = b
			case "max_nodes":
				n, err := strconv.Atoi(val)
				if err != nil || n < 1 || n > 256 {
					return nil, fmt.Errorf("%s:%d: max_nodes must be an integer between 1 and 256", path, idx+1)
				}
				m.Build.MaxNodes = n
			default:
				return nil, fmt.Errorf("%s:%d: unknown [build] field %q", path, idx+1, key)
			}
		case "dependencies":
			s, err := unquoteToml(val)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, idx+1, err)
			}
			m.Dependencies[key] = DependencySpec{Name: key, Rev: s}
		default:
			return nil, fmt.Errorf("%s:%d: key outside supported section [package], [build], or [dependencies]", path, idx+1)
		}
	}
	if m.Package.Name == "" {
		return nil, fmt.Errorf("%s: missing [package].name", path)
	}
	if m.Package.Version == "" {
		m.Package.Version = "0.1.0"
	}
	return m, nil
}

// ParseLockfile parses dyadic.lock records.
func ParseLockfile(path string) (*Lockfile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lock := &Lockfile{Schema: 1}
	var cur *LockEntry
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	for idx, line := range lines {
		clean := strings.TrimSpace(stripTomlComment(line))
		if clean == "" {
			continue
		}
		if clean == "[[package]]" {
			lock.Packages = append(lock.Packages, LockEntry{})
			cur = &lock.Packages[len(lock.Packages)-1]
			continue
		}
		key, val, ok := strings.Cut(clean, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: malformed lockfile entry", path, idx+1)
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if cur == nil {
			if key == "schema" {
				n, err := strconv.Atoi(val)
				if err != nil {
					return nil, fmt.Errorf("%s:%d: invalid schema integer", path, idx+1)
				}
				lock.Schema = n
				continue
			}
			if key == "packages" && val == "[]" {
				continue
			}
			return nil, fmt.Errorf("%s:%d: unexpected field before [[package]]", path, idx+1)
		}
		if key == "capabilities" {
			items, err := parseStringArray(val)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: %w", path, idx+1, err)
			}
			cur.Caps = items
			continue
		}
		strVal, err := unquoteToml(val)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, idx+1, err)
		}
		switch key {
		case "name":
			cur.Name = strVal
		case "version":
			cur.Version = strVal
		case "source":
			cur.Source = strVal
		case "rev":
			cur.Rev = strVal
		case "sha256":
			cur.SHA256 = strVal
		}
	}
	return lock, nil
}

// RenderLockfile renders a deterministic dyadic.lock file.
func RenderLockfile(lock *Lockfile) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("schema = %d\n", lock.Schema))
	sorted := append([]LockEntry(nil), lock.Packages...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, pkg := range sorted {
		b.WriteString("\n[[package]]\n")
		b.WriteString(fmt.Sprintf("name = %q\n", pkg.Name))
		b.WriteString(fmt.Sprintf("version = %q\n", pkg.Version))
		if pkg.Source != "" {
			b.WriteString(fmt.Sprintf("source = %q\n", pkg.Source))
		}
		if pkg.Rev != "" {
			b.WriteString(fmt.Sprintf("rev = %q\n", pkg.Rev))
		}
		b.WriteString(fmt.Sprintf("sha256 = %q\n", pkg.SHA256))
		if len(pkg.Caps) > 0 {
			quoted := make([]string, len(pkg.Caps))
			for i, c := range pkg.Caps {
				quoted[i] = strconv.Quote(c)
			}
			b.WriteString(fmt.Sprintf("capabilities = [%s]\n", strings.Join(quoted, ", ")))
		}
	}
	return b.String()
}

func stripTomlComment(s string) string {
	inStr := false
	esc := false
	for i, r := range s {
		if esc {
			esc = false
			continue
		}
		if r == '\\' && inStr {
			esc = true
			continue
		}
		if r == '"' {
			inStr = !inStr
			continue
		}
		if r == '#' && !inStr {
			return s[:i]
		}
	}
	return s
}

func unquoteToml(s string) (string, error) {
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return "", fmt.Errorf("expected quoted string, got %q", s)
	}
	return strconv.Unquote(s)
}

func parseStringArray(s string) ([]string, error) {
	if !strings.HasPrefix(s, "[") || !strings.HasSuffix(s, "]") {
		return nil, fmt.Errorf("expected string array")
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return nil, nil
	}
	parts := strings.Split(inner, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		u, err := unquoteToml(strings.TrimSpace(p))
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, nil
}
