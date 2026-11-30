package lsp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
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
