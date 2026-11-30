// Package format implements comment-preserving canonical source formatting for Dyadic files.
package format

import (
	"fmt"
	"strings"

	"github.com/DyadicOrg/dyadic-lang/internal/lexer"
)

// Source formats Dyadic source code with canonical 2-space indentation while
// preserving comments and collapsing redundant blank lines.
func Source(file, src string) (string, error) {
	norm := strings.ReplaceAll(src, "\r\n", "\n")
	if _, _, err := lexer.ScanWithComments(file, norm); err != nil {
		return "", err
	}

	rawLines := strings.Split(norm, "\n")
	out := make([]string, 0, len(rawLines))
	indent := 0
	blankRun := 0

	for _, raw := range rawLines {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			blankRun++
			if len(out) > 0 && blankRun == 1 {
				out = append(out, "")
			}
			continue
		}
		blankRun = 0

		leadingCloses := countLeadingClosing(trimmed)
		lineIndent := indent - leadingCloses
		if lineIndent < 0 {
			lineIndent = 0
		}
		if lineIndent == 0 && (strings.HasPrefix(trimmed, "with ") || strings.HasPrefix(trimmed, "within ")) {
			lineIndent = 1
		}

		formattedLine := formatLineSpacing(trimmed)
		out = append(out, strings.Repeat("  ", lineIndent)+formattedLine)

		opens, closes := countBraceDeltaOutsideStringsAndComments(trimmed)
		indent += opens - closes
		if indent < 0 {
			indent = 0
		}
	}

	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return strings.Join(out, "\n") + "\n", nil
}

func countLeadingClosing(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '}' || s[i] == ']' {
			n++
		} else {
			break
		}
	}
	return n
}

func countBraceDeltaOutsideStringsAndComments(line string) (opens, closes int) {
	inStr := false
	esc := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if esc {
			esc = false
			continue
		}
		if ch == '\\' && inStr {
			esc = true
			continue
		}
		if ch == '"' {
			inStr = !inStr
			continue
		}
		if inStr {
			continue
		}
		if ch == '#' || (ch == '/' && i+1 < len(line) && line[i+1] == '/') {
			break
		}
		switch ch {
		case '{', '[':
			opens++
		case '}', ']':
			closes++
		}
	}
	return opens, closes
}

func formatLineSpacing(line string) string {
	// Split trailing comment safely outside strings before collapsing internal multiple spaces.
	codePart := line
	commentPart := ""
	inStr := false
	esc := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if esc {
			esc = false
			continue
		}
		if ch == '\\' && inStr {
			esc = true
			continue
		}
		if ch == '"' {
			inStr = !inStr
			continue
		}
		if !inStr && (ch == '#' || (ch == '/' && i+1 < len(line) && line[i+1] == '/')) {
			codePart = strings.TrimRight(line[:i], " \t")
			commentPart = strings.TrimSpace(line[i:])
			break
		}
	}

	cleanCode := collapseSpacesOutsideStrings(codePart)
	if commentPart != "" {
		if cleanCode == "" {
			return commentPart
		}
		return fmt.Sprintf("%s %s", cleanCode, commentPart)
	}
	return cleanCode
}

func collapseSpacesOutsideStrings(s string) string {
	var b strings.Builder
	inStr := false
	esc := false
	prevSpace := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if esc {
			b.WriteByte(ch)
			esc = false
			prevSpace = false
			continue
		}
		if ch == '\\' && inStr {
			b.WriteByte(ch)
			esc = true
			prevSpace = false
			continue
		}
		if ch == '"' {
			inStr = !inStr
			b.WriteByte(ch)
			prevSpace = false
			continue
		}
		if !inStr && (ch == ' ' || ch == '\t') {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		b.WriteByte(ch)
		prevSpace = false
	}
	return strings.TrimSpace(b.String())
}
