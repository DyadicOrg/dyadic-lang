package lsp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func frameMessage(msg any) []byte {
	b, _ := json.Marshal(msg)
	return []byte(fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(b), string(b)))
}

func TestLSPDiagnosticsAndHover(t *testing.T) {
	var in bytes.Buffer
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{},
	}))
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"method":  "textDocument/didOpen",
		"params": map[string]any{
			"textDocument": map[string]any{
				"uri":  "file:///tmp/sample.dy",
				"text": "cap Console {\n  effect io.write\n  risk safe\n}\nworkflow main() -> Void with [Console] {\n  io.print(\"ok\")\n}\n",
			},
		},
	}))
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "textDocument/hover",
		"params": map[string]any{
			"textDocument": map[string]any{"uri": "file:///tmp/sample.dy"},
			"position":     map[string]any{"line": 0, "character": 5},
		},
	}))
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "textDocument/documentSymbol",
		"params": map[string]any{
			"textDocument": map[string]any{"uri": "file:///tmp/sample.dy"},
		},
	}))
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "textDocument/definition",
		"params": map[string]any{
			"textDocument": map[string]any{"uri": "file:///tmp/sample.dy"},
			"position":     map[string]any{"line": 4, "character": 31},
		},
	}))
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "textDocument/completion",
		"params": map[string]any{
			"textDocument": map[string]any{"uri": "file:///tmp/sample.dy"},
		},
	}))
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"method":  "textDocument/didOpen",
		"params": map[string]any{
			"textDocument": map[string]any{
				"uri":  "file:///tmp/legacy.dyl",
				"text": "lib foo",
			},
		},
	}))
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"method":  "exit",
	}))

	var out bytes.Buffer
	srv := NewServer()
	if err := srv.Serve(&in, &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	reader := bufio.NewReader(&out)
	var frames []string
	for {
		raw, err := readFrame(reader)
		if err != nil {
			break
		}
		frames = append(frames, string(raw))
	}
	if len(frames) < 7 {
		t.Fatalf("expected 7 LSP responses/notifications, got %d: %v", len(frames), frames)
	}
	if !strings.Contains(frames[1], `"diagnostics":[]`) {
		t.Fatalf("expected clean diagnostics for valid sample.dy, got %s", frames[1])
	}
	if !strings.Contains(frames[2], "cap Console") {
		t.Fatalf("expected hover markdown for Console, got %s", frames[2])
	}
	if !strings.Contains(frames[4], `"line":0`) {
		t.Fatalf("expected goto-definition range for Console on line 0, got %s", frames[4])
	}
	if !strings.Contains(frames[5], "io.print") {
		t.Fatalf("expected completion items, got %s", frames[5])
	}
	if !strings.Contains(frames[6], ".dyl is reserved") {
		t.Fatalf("expected .dyl reservation diagnostic, got %s", frames[6])
	}
}

func TestLSPDottedNavigationAndCompletions(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "dyadic.toml"), []byte("[package]\nname = \"app\"\nversion = \"0.1.0\"\n"), 0o644); err != nil {
		t.Fatalf("write dyadic.toml: %v", err)
	}
	helpersPath := filepath.Join(tmp, "helpers.dy")
	helpersSrc := "module app.helpers\npub fn add(a: Int, b: Int) -> Int {\n  a + b\n}\n"
	if err := os.WriteFile(helpersPath, []byte(helpersSrc), 0o644); err != nil {
		t.Fatalf("write helpers.dy: %v", err)
	}
	mainPath := filepath.Join(tmp, "main.dy")
	mainSrc := "module app.main\nimport app.helpers\nimport std.math\nfn run_calc() -> Int {\n  helpers.add(1, math.clamp(5, 0, 3))\n}\n"
	if err := os.WriteFile(mainPath, []byte(mainSrc), 0o644); err != nil {
		t.Fatalf("write main.dy: %v", err)
	}

	mainURI := pathToURI(mainPath)
	helpersURI := pathToURI(helpersPath)

	var in bytes.Buffer
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params":  map[string]any{},
	}))
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"method":  "textDocument/didOpen",
		"params": map[string]any{
			"textDocument": map[string]any{
				"uri":  mainURI,
				"text": mainSrc,
			},
		},
	}))
	// Hover over `helpers.add` (line 4, character 11 is inside `add`)
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "textDocument/hover",
		"params": map[string]any{
			"textDocument": map[string]any{"uri": mainURI},
			"position":     map[string]any{"line": 4, "character": 11},
		},
	}))
	// Hover over `math.clamp` (line 4, character 23 is inside `clamp`)
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "textDocument/hover",
		"params": map[string]any{
			"textDocument": map[string]any{"uri": mainURI},
			"position":     map[string]any{"line": 4, "character": 23},
		},
	}))
	// Definition for `helpers.add`
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "textDocument/definition",
		"params": map[string]any{
			"textDocument": map[string]any{"uri": mainURI},
			"position":     map[string]any{"line": 4, "character": 11},
		},
	}))
	// Definition for `math.clamp`
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "textDocument/definition",
		"params": map[string]any{
			"textDocument": map[string]any{"uri": mainURI},
			"position":     map[string]any{"line": 4, "character": 23},
		},
	}))
	// Completions for Dyadic 0.2 labels
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      6,
		"method":  "textDocument/completion",
		"params": map[string]any{
			"textDocument": map[string]any{"uri": mainURI},
		},
	}))
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"method":  "exit",
	}))

	var out bytes.Buffer
	srv := NewServer()
	if err := srv.Serve(&in, &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}

	reader := bufio.NewReader(&out)
	var frames []string
	for {
		raw, err := readFrame(reader)
		if err != nil {
			break
		}
		frames = append(frames, string(raw))
	}
	if len(frames) < 7 {
		t.Fatalf("expected 7 LSP frames, got %d: %v", len(frames), frames)
	}
	if !strings.Contains(frames[1], `"diagnostics":[]`) {
		t.Fatalf("expected clean workspace diagnostics for main.dy, got %s", frames[1])
	}
	if !strings.Contains(frames[2], "fn add(") {
		t.Fatalf("expected hover signature for helpers.add, got %s", frames[2])
	}
	if !strings.Contains(frames[3], "fn clamp(") {
		t.Fatalf("expected hover signature for math.clamp, got %s", frames[3])
	}
	if !strings.Contains(frames[4], helpersURI) {
		t.Fatalf("expected definition URI %q for helpers.add, got %s", helpersURI, frames[4])
	}
	if !strings.Contains(frames[5], "math.dy") {
		t.Fatalf("expected definition for math.clamp pointing to math.dy, got %s", frames[5])
	}
	for _, label := range []string{`"while"`, `"fs.exists"`, `"shell.exec"`, `"Option"`, `"Result"`} {
		if !strings.Contains(frames[6], label) {
			t.Fatalf("expected Dyadic 0.2 completion label %s in %s", label, frames[6])
		}
	}
}

func TestLSPLocalSymbolsTypesDotCompletionAndLifecycle(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "dyadic.toml"), []byte("[package]\nname = \"app\"\nversion = \"0.1.0\"\n"), 0o644); err != nil {
		t.Fatalf("write dyadic.toml: %v", err)
	}
	srcPath := filepath.Join(tmp, "point.dy")
	src := "module app.point\n\ntype Point = {\n  x: Int,\n  y: Int,\n}\n\nfn move() -> Int {\n  let pt = Point { x: 3, y: 4 }\n  pt.x\n}\n"
	if err := os.WriteFile(srcPath, []byte(src), 0o644); err != nil {
		t.Fatalf("write point.dy: %v", err)
	}
	uri := pathToURI(srcPath)

	var in bytes.Buffer
	in.Write(frameMessage(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{}}))
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"method":  "textDocument/didOpen",
		"params":  map[string]any{"textDocument": map[string]any{"uri": uri, "text": src}},
	}))
	// Hover on local variable `pt` (line 9, char 3)
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "textDocument/hover",
		"params":  map[string]any{"textDocument": map[string]any{"uri": uri}, "position": map[string]any{"line": 9, "character": 3}},
	}))
	// Definition of local variable `pt` -> line 8
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "textDocument/definition",
		"params":  map[string]any{"textDocument": map[string]any{"uri": uri}, "position": map[string]any{"line": 9, "character": 3}},
	}))
	// Hover on `Point` struct type (line 8, char 12)
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "textDocument/hover",
		"params":  map[string]any{"textDocument": map[string]any{"uri": uri}, "position": map[string]any{"line": 8, "character": 12}},
	}))
	// Dot-completion right at `pt.` (line 9, char 5)
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "textDocument/completion",
		"params":  map[string]any{"textDocument": map[string]any{"uri": uri}, "position": map[string]any{"line": 9, "character": 5}},
	}))
	// didClose clears document and emits empty diagnostics
	in.Write(frameMessage(map[string]any{
		"jsonrpc": "2.0",
		"method":  "textDocument/didClose",
		"params":  map[string]any{"textDocument": map[string]any{"uri": uri}},
	}))
	in.Write(frameMessage(map[string]any{"jsonrpc": "2.0", "method": "exit"}))

	var out bytes.Buffer
	srv := NewServer()
	if err := srv.Serve(&in, &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	reader := bufio.NewReader(&out)
	var frames []string
	for {
		raw, err := readFrame(reader)
		if err != nil {
			break
		}
		frames = append(frames, string(raw))
	}
	if len(frames) < 7 {
		t.Fatalf("expected >= 7 frames, got %d: %v", len(frames), frames)
	}
	if !strings.Contains(frames[2], "let pt: Point") {
		t.Fatalf("expected hover markdown for local var pt: Point, got %s", frames[2])
	}
	if !strings.Contains(frames[3], `"line":8`) {
		t.Fatalf("expected definition line 8 for local var pt, got %s", frames[3])
	}
	if !strings.Contains(frames[4], "type Point = { x: Int, y: Int }") {
		t.Fatalf("expected hover struct fields for Point, got %s", frames[4])
	}
	if !strings.Contains(frames[5], `"label":"y"`) || !strings.Contains(frames[5], `"label":"x"`) {
		t.Fatalf("expected struct field dot completions on pt., got %s", frames[5])
	}
	if !strings.Contains(frames[6], `"diagnostics":[]`) {
		t.Fatalf("expected cleared diagnostics on didClose, got %s", frames[6])
	}
}
