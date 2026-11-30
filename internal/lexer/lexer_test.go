package lexer

import "testing"

func TestScanProgramAndDurations(t *testing.T) {
	src := `// comment
module demo
# another comment
pub fx main() -> Int with [WebRead] {
  let limit = 250ms
  let price = 0.25
  if limit == 250ms and not false {
    return 0
  }
  1 |> f
}
`
	toks, err := Scan("demo.dy", src)
	if err != nil {
		t.Fatal(err)
	}
	if len(toks) < 10 {
		t.Fatalf("too few tokens: %d", len(toks))
	}
	foundDuration := false
	foundPipe := false
	for _, tok := range toks {
		if tok.Kind == Duration && tok.Lexeme == "250ms" {
			foundDuration = true
		}
		if tok.Kind == Pipe {
			foundPipe = true
		}
	}
	if !foundDuration || !foundPipe {
		t.Fatalf("missing expected tokens: duration=%v pipe=%v", foundDuration, foundPipe)
	}
	if toks[len(toks)-1].Kind != EOF {
		t.Fatalf("expected EOF last token")
	}
}

func TestScanRejectsNulAndUnterminatedString(t *testing.T) {
	if _, err := Scan("bad.dy", "module a\x00"); err == nil {
		t.Fatal("expected NUL rejection")
	}
	if _, err := Scan("bad.dy", "let x = \"abc\n"); err == nil {
		t.Fatal("expected unterminated string error")
	}
}
