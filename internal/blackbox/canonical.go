// Package blackbox implements RFC 8785 canonical JSON serialization, SHA-256 event
// hash chaining, salted content commitments, and Ed25519 checkpoint bundles
// wire-compatible with dyadic.blackbox.bundle/1.
package blackbox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Canonicalize encodes v as canonical RFC 8785 JSON UTF-8 bytes.
func Canonicalize(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CanonicalString returns canonical RFC 8785 JSON as a string.
func CanonicalString(v any) (string, error) {
	b, err := Canonicalize(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case int:
		buf.WriteString(strconv.Itoa(x))
	case int32:
		buf.WriteString(strconv.FormatInt(int64(x), 10))
	case int64:
		buf.WriteString(strconv.FormatInt(x, 10))
	case uint64:
		buf.WriteString(strconv.FormatUint(x, 10))
	case float32:
		return writeCanonicalFloat(buf, float64(x))
	case float64:
		return writeCanonicalFloat(buf, x)
	case json.Number:
		f, err := x.Float64()
		if err != nil {
			return err
		}
		return writeCanonicalFloat(buf, f)
	case string:
		writeCanonicalString(buf, x)
	case []string:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, item)
		}
		buf.WriteByte(']')
	case []any:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		return writeCanonicalMap(buf, x)
	case map[string]string:
		m := make(map[string]any, len(x))
		for k, val := range x {
			m[k] = val
		}
		return writeCanonicalMap(buf, m)
	default:
		// Normalize arbitrary structs or typed slices through JSON decoder with UseNumber.
		raw, err := json.Marshal(x)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var normalized any
		if err := dec.Decode(&normalized); err != nil {
			return err
		}
		return writeCanonical(buf, normalized)
	}
	return nil
}

func writeCanonicalMap(buf *bytes.Buffer, m map[string]any) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return compareUTF16(keys[i], keys[j]) < 0
	})
	buf.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		writeCanonicalString(buf, k)
		buf.WriteByte(':')
		if err := writeCanonical(buf, m[k]); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

// compareUTF16 compares two strings lexicographically by UTF-16 code units as required by RFC 8785.
func compareUTF16(a, b string) int {
	if a == b {
		return 0
	}
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	if len(ua) < len(ub) {
		return -1
	}
	return 1
}

func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// writeCanonicalFloat formats IEEE-754 float64 matching ES6 Number.toString (RFC 8785).
func writeCanonicalFloat(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("non-finite float cannot be canonicalized")
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	neg := f < 0
	if neg {
		f = -f
		buf.WriteByte('-')
	}
	if f >= 1e-6 && f < 1e21 {
		s := strconv.FormatFloat(f, 'f', -1, 64)
		if idx := strings.IndexByte(s, '.'); idx >= 0 {
			s = strings.TrimRight(s, "0")
			s = strings.TrimRight(s, ".")
		}
		buf.WriteString(s)
		return nil
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	// Strip leading '+' in positive exponents if missing, normalize e+0n -> e+n.
	if idx := strings.IndexByte(s, 'e'); idx >= 0 {
		mant := s[:idx]
		expPart := s[idx+1:]
		sign := ""
		if strings.HasPrefix(expPart, "+") {
			sign = "+"
			expPart = expPart[1:]
		} else if strings.HasPrefix(expPart, "-") {
			sign = "-"
			expPart = expPart[1:]
		}
		expVal, err := strconv.Atoi(expPart)
		if err == nil {
			s = mant + "e" + sign + strconv.Itoa(expVal)
		}
	}
	buf.WriteString(s)
	return nil
}
