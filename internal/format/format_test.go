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
