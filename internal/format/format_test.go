package format

import (
	"testing"
)

func TestCanonicalFormatPreservesCommentsAndIndentsBlocks(t *testing.T) {
	dirty := "module demo.fmt\n\n# Important capability note\n   cap Console {\n\teffect   io.write\n      risk safe\n   }\n\n\nfn add(a: Int, b: Int) -> Int {\n  a + b   // trailing comment\n}\n"
	want := "module demo.fmt\n\n# Important capability note\ncap Console {\n  effect io.write\n  risk safe\n}\n\nfn add(a: Int, b: Int) -> Int {\n  a + b // trailing comment\n}\n"

	got, err := Source("dirty.dy", dirty)
	if err != nil {
		t.Fatalf("Source failed: %v", err)
	}
	if got != want {
		t.Fatalf("format mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}

func TestFormatWave2SyntaxRoundTrip(t *testing.T) {
	dirty := "type P = {\n x: Int,\n}\n\nfn demo(p: P, n: Int) -> Str {\n p.x += 2\n let xs = 0..=5\n let ok = 3 in xs\n match n {\n v when v > 0 => \"pos=${p.x}\",\n _ => \"ok=${ok}\",\n }\n}\n"
	want := "type P = {\n  x: Int,\n}\n\nfn demo(p: P, n: Int) -> Str {\n  p.x += 2\n  let xs = 0..=5\n  let ok = 3 in xs\n  match n {\n    v when v > 0 => \"pos=${p.x}\",\n    _ => \"ok=${ok}\",\n  }\n}\n"

	got, err := Source("wave2.dy", dirty)
	if err != nil {
		t.Fatalf("Source failed on wave2 syntax: %v", err)
	}
	if got != want {
		t.Fatalf("wave2 format mismatch:\ngot:\n%s\nwant:\n%s", got, want)
	}
}
