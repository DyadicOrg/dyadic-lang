// Package lexer scans UTF-8 Dyadic source code into tokens with exact spans.
package lexer

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

type Kind string

const (
	EOF      Kind = "EOF"
	Ident    Kind = "IDENT"
	Int      Kind = "INT"
	Float    Kind = "FLOAT"
	String   Kind = "STRING"
	Duration Kind = "DURATION"

	LBrace   Kind = "{"
	RBrace   Kind = "}"
	LParen   Kind = "("
	RParen   Kind = ")"
	LBracket Kind = "["
	RBracket Kind = "]"
	Comma    Kind = ","
	Colon    Kind = ":"
	Dot      Kind = "."
	DotDot   Kind = ".."
	DotDotEq Kind = "..="
	Assign   Kind = "="
	Arrow    Kind = "->"
	FatArrow Kind = "=>"
	Pipe     Kind = "|>"

	Plus        Kind = "+"
	Minus       Kind = "-"
	Star        Kind = "*"
	Slash       Kind = "/"
	Pct         Kind = "%"
	Bang        Kind = "!"
	Question    Kind = "?"
	PlusAssign  Kind = "+="
	MinusAssign Kind = "-="
	StarAssign  Kind = "*="
	SlashAssign Kind = "/="
	Eq          Kind = "=="
	Neq         Kind = "!="
	Lt          Kind = "<"
	Lte         Kind = "<="
	Gt          Kind = ">"
	Gte         Kind = ">="
	AmpAmp      Kind = "&&"
	PipePipe    Kind = "||"

	Comment Kind = "COMMENT"

	Module       Kind = "module"
	Import       Kind = "import"
	Pub          Kind = "pub"
	Cap          Kind = "cap"
	Type         Kind = "type"
	Enum         Kind = "enum"
	Role         Kind = "role"
	Agent        Kind = "agent"
	Fn           Kind = "fn"
	Fx           Kind = "fx"
	Speculatable Kind = "speculatable"
	Workflow     Kind = "workflow"
	Test         Kind = "test"
	System       Kind = "system"
	Package      Kind = "package"
	Let          Kind = "let"
	If           Kind = "if"
	Else         Kind = "else"
	Match        Kind = "match"
	When         Kind = "when"
	Retry        Kind = "retry"
	Backoff      Kind = "backoff"
	Timeout      Kind = "timeout"
	On           Kind = "on"
	Failure      Kind = "failure"
	Stop         Kind = "stop"
	Break        Kind = "break"
	Continue     Kind = "continue"
	Require      Kind = "require"
	Approval     Kind = "approval"
	Verify       Kind = "verify"
	Using        Kind = "using"
	With         Kind = "with"
	Within       Kind = "within"
	For          Kind = "for"
	While        Kind = "while"
	In           Kind = "in"
	Return       Kind = "return"
	Allow        Kind = "allow"
	Ask          Kind = "ask"
	Deny         Kind = "deny"
	Mode         Kind = "mode"
	Audit        Kind = "audit"
	Budget       Kind = "budget"
	Version      Kind = "version"
	Requires     Kind = "requires"
	True         Kind = "true"
	False        Kind = "false"
	And          Kind = "and"
	Or           Kind = "or"
	Not          Kind = "not"
)

var keywords = map[string]Kind{
	"module":       Module,
	"import":       Import,
	"pub":          Pub,
	"cap":          Cap,
	"type":         Type,
	"enum":         Enum,
	"role":         Role,
	"agent":        Agent,
	"fn":           Fn,
	"fx":           Fx,
	"speculatable": Speculatable,
	"workflow":     Workflow,
	"test":         Test,
	"system":       System,
	"package":      Package,
	"let":          Let,
	"if":           If,
	"else":         Else,
	"match":        Match,
	"when":         When,
	"retry":        Retry,
	"backoff":      Backoff,
	"timeout":      Timeout,
	"on":           On,
	"failure":      Failure,
	"stop":         Stop,
	"break":        Break,
	"continue":     Continue,
	"require":      Require,
	"approval":     Approval,
	"verify":       Verify,
	"using":        Using,
	"with":         With,
	"within":       Within,
	"for":          For,
	"while":        While,
	"in":           In,
	"return":       Return,
	"allow":        Allow,
	"ask":          Ask,
	"deny":         Deny,
	"mode":         Mode,
	"audit":        Audit,
	"budget":       Budget,
	"version":      Version,
	"requires":     Requires,
	"true":         True,
	"false":        False,
	"and":          And,
	"or":           Or,
	"not":          Not,
}

type Span struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Col    int    `json:"col"`
	Offset int    `json:"offset"`
	Length int    `json:"length"`
}

func (s Span) String() string {
	return fmt.Sprintf("%s:%d:%d", s.File, s.Line, s.Col)
}

type Token struct {
	Kind    Kind
	Lexeme  string
	Literal string
	Span    Span
}

// Scan converts Dyadic source bytes into a slice of tokens ending with EOF.
func Scan(file, src string) ([]Token, error) {
	toks, _, err := ScanWithComments(file, src)
	return toks, err
}

// ScanWithComments scans tokens while preserving # and // comment tokens separately.
func ScanWithComments(file, src string) ([]Token, []Token, error) {
	if !utf8.ValidString(src) {
		return nil, nil, fmt.Errorf("%s: source must be valid UTF-8", file)
	}
	if strings.ContainsRune(src, '\x00') {
		return nil, nil, fmt.Errorf("%s: source cannot contain NUL bytes", file)
	}
	s := &scanner{
		file: file,
		src:  src,
		line: 1,
		col:  1,
	}
	toks, err := s.scanAll()
	return toks, s.comments, err
}

type scanner struct {
	file     string
	src      string
	offset   int
	line     int
	col      int
	comments []Token
}

func (s *scanner) scanAll() ([]Token, error) {
	var out []Token
	for s.offset < len(s.src) {
		r, w := s.peek()
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			s.advance(r, w)
			continue
		}
		if r == '#' {
			s.skipLineComment()
			continue
		}
		if r == '/' && strings.HasPrefix(s.src[s.offset:], "//") {
			s.skipLineComment()
			continue
		}
		startLine, startCol, startOff := s.line, s.col, s.offset
		if strings.HasPrefix(s.src[s.offset:], "..=") {
			s.offset += 3
			s.col += 3
			out = append(out, Token{
				Kind:   DotDotEq,
				Lexeme: "..=",
				Span:   Span{File: s.file, Line: startLine, Col: startCol, Offset: startOff, Length: 3},
			})
			continue
		}
		if strings.HasPrefix(s.src[s.offset:], "..") {
			s.offset += 2
			s.col += 2
			out = append(out, Token{
				Kind:   DotDot,
				Lexeme: "..",
				Span:   Span{File: s.file, Line: startLine, Col: startCol, Offset: startOff, Length: 2},
			})
			continue
		}
		if two := s.matchTwo(); two != "" {
			s.offset += 2
			s.col += 2
			out = append(out, Token{
				Kind:   Kind(two),
				Lexeme: two,
				Span:   Span{File: s.file, Line: startLine, Col: startCol, Offset: startOff, Length: 2},
			})
			continue
		}
		switch r {
		case '{', '}', '(', ')', '[', ']', ',', ':', '.', '=', '+', '-', '*', '/', '%', '<', '>', '!', '?':
			s.advance(r, w)
			k := Kind(string(r))
			out = append(out, Token{
				Kind:   k,
				Lexeme: string(r),
				Span:   Span{File: s.file, Line: startLine, Col: startCol, Offset: startOff, Length: w},
			})
			continue
		case '"':
			tok, err := s.scanString()
			if err != nil {
				return nil, err
			}
			out = append(out, tok)
			continue
		}
		if unicode.IsDigit(r) {
			tok, err := s.scanNumberOrDuration()
			if err != nil {
				return nil, err
			}
			out = append(out, tok)
			continue
		}
		if isIdentStart(r) {
			tok := s.scanIdentOrKeyword()
			out = append(out, tok)
			continue
		}
		return nil, fmt.Errorf("%s:%d:%d: unexpected character %q", s.file, startLine, startCol, r)
	}
	out = append(out, Token{
		Kind: EOF,
		Span: Span{File: s.file, Line: s.line, Col: s.col, Offset: s.offset},
	})
	return out, nil
}

func (s *scanner) peek() (rune, int) {
	return utf8.DecodeRuneInString(s.src[s.offset:])
}

func (s *scanner) advance(r rune, w int) {
	s.offset += w
	if r == '\n' {
		s.line++
		s.col = 1
	} else {
		s.col++
	}
}

func (s *scanner) skipLineComment() {
	startLine, startCol, startOff := s.line, s.col, s.offset
	for s.offset < len(s.src) {
		r, w := s.peek()
		if r == '\n' {
			text := strings.TrimRight(s.src[startOff:s.offset], "\r")
			s.comments = append(s.comments, Token{
				Kind:    Comment,
				Lexeme:  text,
				Literal: text,
				Span:    Span{File: s.file, Line: startLine, Col: startCol, Offset: startOff, Length: len(text)},
			})
			s.advance(r, w)
			return
		}
		s.advance(r, w)
	}
	text := strings.TrimRight(s.src[startOff:s.offset], "\r")
	s.comments = append(s.comments, Token{
		Kind:    Comment,
		Lexeme:  text,
		Literal: text,
		Span:    Span{File: s.file, Line: startLine, Col: startCol, Offset: startOff, Length: len(text)},
	})
}

func (s *scanner) matchTwo() string {
	if s.offset+2 > len(s.src) {
		return ""
	}
	pair := s.src[s.offset : s.offset+2]
	switch pair {
	case "->", "=>", "|>", "==", "!=", "<=", ">=", "&&", "||", "+=", "-=", "*=", "/=":
		return pair
	}
	return ""
}

func (s *scanner) scanString() (Token, error) {
	startLine, startCol, startOff := s.line, s.col, s.offset
	s.advance('"', 1)
	var buf strings.Builder
	for s.offset < len(s.src) {
		r, w := s.peek()
		if r == '"' {
			s.advance(r, w)
			return Token{
				Kind:    String,
				Lexeme:  s.src[startOff:s.offset],
				Literal: buf.String(),
				Span:    Span{File: s.file, Line: startLine, Col: startCol, Offset: startOff, Length: s.offset - startOff},
			}, nil
		}
		if r == '\\' {
			s.advance(r, w)
			if s.offset >= len(s.src) {
				break
			}
			esc, ew := s.peek()
			s.advance(esc, ew)
			switch esc {
			case 'n':
				buf.WriteByte('\n')
			case 'r':
				buf.WriteByte('\r')
			case 't':
				buf.WriteByte('\t')
			case '"':
				buf.WriteByte('"')
			case '\\':
				buf.WriteByte('\\')
			case '$':
				buf.WriteByte('$')
			default:
				return Token{}, fmt.Errorf("%s:%d:%d: unknown escape sequence \\%c", s.file, s.line, s.col-1, esc)
			}
			continue
		}
		if r == '\n' {
			return Token{}, fmt.Errorf("%s:%d:%d: unterminated string literal", s.file, startLine, startCol)
		}
		s.advance(r, w)
		buf.WriteRune(r)
	}
	return Token{}, fmt.Errorf("%s:%d:%d: unterminated string literal", s.file, startLine, startCol)
}

func (s *scanner) scanNumberOrDuration() (Token, error) {
	startLine, startCol, startOff := s.line, s.col, s.offset
	isFloat := false
	for s.offset < len(s.src) {
		r, w := s.peek()
		if unicode.IsDigit(r) {
			s.advance(r, w)
			continue
		}
		if r == '.' && !isFloat && s.offset+1 < len(s.src) && unicode.IsDigit(rune(s.src[s.offset+1])) {
			isFloat = true
			s.advance(r, w)
			continue
		}
		break
	}
	if !isFloat && s.offset < len(s.src) {
		rest := s.src[s.offset:]
		for _, unit := range []string{"ms", "s", "m", "h"} {
			if strings.HasPrefix(rest, unit) {
				after := s.offset + len(unit)
				if after == len(s.src) || !isIdentPart(rune(s.src[after])) {
					for range unit {
						r, w := s.peek()
						s.advance(r, w)
					}
					lex := s.src[startOff:s.offset]
					return Token{
						Kind:   Duration,
						Lexeme: lex,
						Span:   Span{File: s.file, Line: startLine, Col: startCol, Offset: startOff, Length: s.offset - startOff},
					}, nil
				}
			}
		}
	}
	lex := s.src[startOff:s.offset]
	k := Int
	if isFloat {
		k = Float
	}
	return Token{
		Kind:   k,
		Lexeme: lex,
		Span:   Span{File: s.file, Line: startLine, Col: startCol, Offset: startOff, Length: s.offset - startOff},
	}, nil
}

func (s *scanner) scanIdentOrKeyword() Token {
	startLine, startCol, startOff := s.line, s.col, s.offset
	for s.offset < len(s.src) {
		r, w := s.peek()
		if !isIdentPart(r) {
			break
		}
		s.advance(r, w)
	}
	lex := s.src[startOff:s.offset]
	k := Ident
	if kw, ok := keywords[lex]; ok {
		k = kw
	}
	return Token{
		Kind:   k,
		Lexeme: lex,
		Span:   Span{File: s.file, Line: startLine, Col: startCol, Offset: startOff, Length: s.offset - startOff},
	}
}

func isIdentStart(r rune) bool {
	return unicode.IsLetter(r) || r == '_'
}

func isIdentPart(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
}
