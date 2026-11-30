// Package std embeds the built-in Dyadic standard library source modules.
package std

import (
	"embed"
	"strings"
)

//go:embed *.dy *.dyt
var Files embed.FS

// BuiltinModules returns embedded module name -> (filename, content) pairs.
func BuiltinModules() map[string]struct {
	Path    string
	Content string
} {
	out := make(map[string]struct {
		Path    string
		Content string
	})
	entries, err := Files.ReadDir(".")
	if err != nil {
		return out
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		raw, err := Files.ReadFile(ent.Name())
		if err != nil {
			continue
		}
		base := strings.TrimSuffix(strings.TrimSuffix(ent.Name(), ".dyt"), ".dy")
		out["std."+base] = struct {
			Path    string
			Content string
		}{
			Path:    "std/" + ent.Name(),
			Content: strings.ReplaceAll(string(raw), "\r\n", "\n"),
		}
	}
	return out
}
