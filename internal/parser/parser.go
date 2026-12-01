// Package parser parses .dy, .dyt, .dyw, .dyp, and .dys source files into typed ASTs.
package parser

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/DyadicOrg/dyadic-lang/internal/ast"
	"github.com/DyadicOrg/dyadic-lang/internal/lexer"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
)

type parser struct {
	kind             project.FileKind
	tokens           []lexer.Token
	pos              int
	inMatchGuard     bool
	noEmptyStructLit bool
}

// ParseFile parses source tokens enforcing the structural rules for kind.
func ParseFile(path string, kind project.FileKind, src string) (*ast.ModuleFile, error) {
	if _, err := project.ValidateExtension(path); err != nil {
		return nil, err
	}
	toks, err := lexer.Scan(path, src)
	if err != nil {
		return nil, err
	}
	p := &parser{kind: kind, tokens: toks}
	return p.parseModuleFile(path)
}

func (p *parser) cur() lexer.Token {
	if p.pos >= len(p.tokens) {
		return p.tokens[len(p.tokens)-1]
	}
	return p.tokens[p.pos]
}

func (p *parser) peekKind(offset int) lexer.Kind {
	idx := p.pos + offset
	if idx < 0 || idx >= len(p.tokens) {
		return lexer.EOF
	}
	return p.tokens[idx].Kind
}

func (p *parser) advance() lexer.Token {
	t := p.cur()
	if t.Kind != lexer.EOF {
		p.pos++
	}
	return t
}

func (p *parser) check(k lexer.Kind) bool {
	return p.cur().Kind == k
}

func (p *parser) match(k lexer.Kind) bool {
	if p.check(k) {
		p.pos++
		return true
	}
	return false
}

func (p *parser) expect(k lexer.Kind, ctx string) (lexer.Token, error) {
	if !p.check(k) {
		t := p.cur()
		return t, fmt.Errorf("%s: expected %s %s, got %s (%q)", t.Span, k, ctx, t.Kind, t.Lexeme)
	}
	return p.advance(), nil
}

func isSoftKeyword(k lexer.Kind) bool {
	switch k {
	case lexer.Role, lexer.Agent, lexer.System, lexer.Package, lexer.Budget,
		lexer.Version, lexer.Requires, lexer.Allow, lexer.Ask, lexer.Deny,
		lexer.Mode, lexer.Audit, lexer.Using, lexer.On, lexer.Failure,
		lexer.Stop, lexer.Continue, lexer.Approval, lexer.For,
		lexer.In, lexer.Test:
		return true
	default:
		return false
	}
}

func isWordKind(k lexer.Kind) bool {
	if k == lexer.Ident || isSoftKeyword(k) {
		return true
	}
	s := string(k)
	return len(s) > 0 && s[0] >= 'a' && s[0] <= 'z'
}

func flattenIdentChain(e ast.Expr) (string, bool) {
	switch t := e.(type) {
	case *ast.IdentExpr:
		return t.Name, t.Name != ""
	case *ast.FieldExpr:
		prefix, ok := flattenIdentChain(t.Target)
		if !ok || t.Field == "" {
			return "", false
		}
		return prefix + "." + t.Field, true
	default:
		return "", false
	}
}

func flattenStructTarget(e ast.Expr) (string, bool) {
	switch t := e.(type) {
	case *ast.IdentExpr:
		if len(t.Name) > 0 && t.Name[0] >= 'A' && t.Name[0] <= 'Z' {
			return t.Name, true
		}
		return "", false
	case *ast.FieldExpr:
		if len(t.Field) == 0 || t.Field[0] < 'A' || t.Field[0] > 'Z' {
			return "", false
		}
		prefix, ok := flattenIdentChain(t.Target)
		if !ok {
			return "", false
		}
		return prefix + "." + t.Field, true
	default:
		return "", false
	}
}

func (p *parser) expectIdent(ctx string) (lexer.Token, error) {
	t := p.cur()
	if t.Kind == lexer.Ident || isSoftKeyword(t.Kind) {
		return p.advance(), nil
	}
	return t, fmt.Errorf("%s: expected identifier %s, got %s (%q)", t.Span, ctx, t.Kind, t.Lexeme)
}

func (p *parser) parseModuleFile(path string) (*ast.ModuleFile, error) {
	mf := &ast.ModuleFile{Path: path, Kind: p.kind}

	if p.kind == project.KindSystem {
		if !p.check(lexer.System) {
			return nil, fmt.Errorf("%s: .dys system configuration files must start with `system <name>`", p.cur().Span)
		}
		p.advance()
		name, err := p.parseDottedName()
		if err != nil {
			return nil, err
		}
		mf.System = name
	} else if p.kind == project.KindPackage {
		if !p.check(lexer.Package) {
			return nil, fmt.Errorf("%s: .dyp package files must start with `package <name>`", p.cur().Span)
		}
		tok := p.advance()
		name, err := p.parseDottedName()
		if err != nil {
			return nil, err
		}
		pkg := &ast.PackageHeader{Name: name, Span: tok.Span}
		for p.check(lexer.Version) || p.check(lexer.Requires) {
			if p.match(lexer.Version) {
				ver, err := p.expect(lexer.String, "package version")
				if err != nil {
					return nil, err
				}
				pkg.Version = ver.Literal
			} else if p.match(lexer.Requires) {
				list, err := p.parseIdentList()
				if err != nil {
					return nil, err
				}
				pkg.Requires = list
			}
		}
		if pkg.Version == "" {
			return nil, fmt.Errorf("%s: package %q must declare `version \"...\"`", tok.Span, name)
		}
		mf.Package = pkg
	} else if p.match(lexer.Module) {
		name, err := p.parseDottedName()
		if err != nil {
			return nil, err
		}
		mf.Module = name
	}

	for p.match(lexer.Import) {
		span := p.cur().Span
		target, err := p.parseDottedName()
		if err != nil {
			return nil, err
		}
		mf.Imports = append(mf.Imports, ast.ImportDecl{Path: target, Span: span})
	}

	for !p.check(lexer.EOF) {
		if p.kind == project.KindSystem {
			switch p.cur().Kind {
			case lexer.Mode:
				p.advance()
				val, err := p.parseIdentOrKeywordWord()
				if err != nil {
					return nil, err
				}
				mf.Mode = val
				continue
			case lexer.Audit:
				p.advance()
				val, err := p.parseIdentOrKeywordWord()
				if err != nil {
					return nil, err
				}
				mf.Audit = val
				continue
			case lexer.Allow, lexer.Ask, lexer.Deny:
				tok := p.advance()
				target, err := p.parseDottedName()
				if err != nil {
					return nil, err
				}
				mf.Rules = append(mf.Rules, ast.PolicyRule{Effect: tok.Lexeme, Target: target, Span: tok.Span})
				continue
			}
		}

		pub := p.match(lexer.Pub)
		speculatable := p.match(lexer.Speculatable)
		if speculatable && !p.check(lexer.Fx) {
			return nil, fmt.Errorf("%s: `speculatable` may only qualify an `fx` declaration", p.cur().Span)
		}

		var decl ast.Decl
		var err error
		switch p.cur().Kind {
		case lexer.Type:
			decl, err = p.parseTypeDecl(pub)
		case lexer.Enum:
			decl, err = p.parseEnumDecl(pub)
		case lexer.Cap:
			decl, err = p.parseCapDecl(pub)
		case lexer.Role:
			decl, err = p.parseRoleDecl(pub)
		case lexer.Agent:
			decl, err = p.parseAgentDecl(pub)
		case lexer.Budget:
			decl, err = p.parseBudgetDecl(pub)
		case lexer.Fn, lexer.Fx, lexer.Workflow:
			decl, err = p.parseFuncOrWorkflow(pub, speculatable)
		case lexer.Test:
			if pub || speculatable {
				return nil, fmt.Errorf("%s: `test` block cannot have pub or speculatable modifier", p.cur().Span)
			}
			decl, err = p.parseTestDecl()
		default:
			return nil, fmt.Errorf("%s: unexpected top-level token %s (%q)", p.cur().Span, p.cur().Kind, p.cur().Lexeme)
		}
		if err != nil {
			return nil, err
		}
		if err := p.enforceFileKindConstraint(decl); err != nil {
			return nil, err
		}
		mf.Decls = append(mf.Decls, decl)
	}
	return mf, nil
}

func (p *parser) parseTestDecl() (ast.Decl, error) {
	span := p.advance().Span
	nameTok, err := p.expect(lexer.String, "test description")
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(lexer.LBrace, "opening test body"); err != nil {
		return nil, err
	}
	body, err := p.parseBlockBody()
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(lexer.RBrace, "closing test body"); err != nil {
		return nil, err
	}
	return &ast.TestDecl{Name: nameTok.Literal, Body: body, Span: span}, nil
}

func (p *parser) enforceFileKindConstraint(d ast.Decl) error {
	switch p.kind {
	case project.KindTypes:
		if _, isTest := d.(*ast.TestDecl); isTest {
			return fmt.Errorf("%s: .dyt interface files cannot contain `test` blocks", d.GetSpan())
		}
		if fn, ok := d.(*ast.FuncDecl); ok {
			if fn.HasBody {
				return fmt.Errorf("%s: .dyt interface files cannot define implementation bodies for %q", fn.Span, fn.Name)
			}
			if fn.Workflow {
				return fmt.Errorf("%s: .dyt files declare types, capabilities, roles, and signatures, not workflows", fn.Span)
			}
		}
	case project.KindWorkflow:
		switch d.(type) {
		case *ast.TypeDecl, *ast.EnumDecl, *ast.CapDecl, *ast.RoleDecl, *ast.AgentDecl, *ast.BudgetDecl, *ast.TestDecl, *ast.FuncDecl:
			return nil
		default:
			return fmt.Errorf("%s: unsupported declaration in .dyw standalone workflow", d.GetSpan())
		}
	case project.KindSystem:
		switch d.(type) {
		case *ast.RoleDecl, *ast.BudgetDecl, *ast.CapDecl:
			return nil
		default:
			return fmt.Errorf("%s: .dys system config permits only mode, audit, allow/ask/deny rules, role, budget, and cap", d.GetSpan())
		}
	}
	return nil
}

func (p *parser) parseDottedName() (string, error) {
	first, err := p.parseIdentOrKeywordWord()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(first)
	for p.match(lexer.Dot) {
		part, err := p.parseIdentOrKeywordWord()
		if err != nil {
			return "", err
		}
		b.WriteByte('.')
		b.WriteString(part)
	}
	return b.String(), nil
}

func (p *parser) parseIdentOrKeywordWord() (string, error) {
	t := p.cur()
	if t.Kind == lexer.EOF || t.Kind == lexer.String || t.Kind == lexer.Int || t.Kind == lexer.Float || t.Kind == lexer.Duration ||
		t.Kind == lexer.LBrace || t.Kind == lexer.RBrace || t.Kind == lexer.LParen || t.Kind == lexer.RParen ||
		t.Kind == lexer.LBracket || t.Kind == lexer.RBracket || t.Kind == lexer.Comma || t.Kind == lexer.Colon || t.Kind == lexer.Dot {
		return "", fmt.Errorf("%s: expected identifier, got %s (%q)", t.Span, t.Kind, t.Lexeme)
	}
	p.advance()
	return t.Lexeme, nil
}

func (p *parser) parseStructFieldKey(ctx string) (lexer.Token, error) {
	t := p.cur()
	if isWordKind(t.Kind) {
		p.advance()
		return t, nil
	}
	return t, fmt.Errorf("%s: expected identifier %s, got %s (%q)", t.Span, ctx, t.Kind, t.Lexeme)
}

func (p *parser) parseTypeRef() (ast.TypeRef, error) {
	t := p.cur()
	if p.match(lexer.LBrace) {
		var fields []ast.Field
		for !p.check(lexer.RBrace) {
			fnTok, err := p.parseStructFieldKey("record field name")
			if err != nil {
				return ast.TypeRef{}, err
			}
			if _, err := p.expect(lexer.Colon, "after field name"); err != nil {
				return ast.TypeRef{}, err
			}
			ft, err := p.parseTypeRef()
			if err != nil {
				return ast.TypeRef{}, err
			}
			fields = append(fields, ast.Field{Name: fnTok.Lexeme, Type: ft, Span: fnTok.Span})
			p.match(lexer.Comma)
		}
		if _, err := p.expect(lexer.RBrace, "closing record type"); err != nil {
			return ast.TypeRef{}, err
		}
		return ast.TypeRef{Name: "Record", Fields: fields, Span: t.Span}, nil
	}
	if p.match(lexer.Fn) {
		if _, err := p.expect(lexer.LParen, "opening function type parameters"); err != nil {
			return ast.TypeRef{}, err
		}
		var params []ast.TypeRef
		for !p.check(lexer.RParen) {
			pt, err := p.parseTypeRef()
			if err != nil {
				return ast.TypeRef{}, err
			}
			params = append(params, pt)
			if !p.match(lexer.Comma) {
				break
			}
		}
		if _, err := p.expect(lexer.RParen, "closing function type parameters"); err != nil {
			return ast.TypeRef{}, err
		}
		if _, err := p.expect(lexer.Arrow, "after function type parameters"); err != nil {
			return ast.TypeRef{}, err
		}
		ret, err := p.parseTypeRef()
		if err != nil {
			return ast.TypeRef{}, err
		}
		return ast.TypeRef{Name: "Fn", IsFunc: true, Params: params, Return: &ret, Span: t.Span}, nil
	}
	name, err := p.parseDottedName()
	if err != nil {
		return ast.TypeRef{}, err
	}
	tr := ast.TypeRef{Name: name, Span: t.Span}
	if p.match(lexer.Lt) {
		for !p.check(lexer.Gt) {
			arg, err := p.parseTypeRef()
			if err != nil {
				return ast.TypeRef{}, err
			}
			tr.Args = append(tr.Args, arg)
			if !p.match(lexer.Comma) {
				break
			}
		}
		if _, err := p.expect(lexer.Gt, "closing type arguments"); err != nil {
			return ast.TypeRef{}, err
		}
	}
	return tr, nil
}

func (p *parser) parseTypeParams() ([]string, error) {
	if !p.match(lexer.Lt) {
		return nil, nil
	}
	var out []string
	for !p.check(lexer.Gt) {
		tok, err := p.expect(lexer.Ident, "generic type parameter")
		if err != nil {
			return nil, err
		}
		out = append(out, tok.Lexeme)
		if !p.match(lexer.Comma) {
			break
		}
	}
	if _, err := p.expect(lexer.Gt, "closing type parameter list"); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *parser) parseTypeDecl(pub bool) (ast.Decl, error) {
	span := p.advance().Span
	nameTok, err := p.expect(lexer.Ident, "type name")
	if err != nil {
		return nil, err
	}
	tparams, err := p.parseTypeParams()
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(lexer.Assign, "in type declaration"); err != nil {
		return nil, err
	}
	ref, err := p.parseTypeRef()
	if err != nil {
		return nil, err
	}
	return &ast.TypeDecl{Pub: pub, Name: nameTok.Lexeme, TypeParams: tparams, Alias: ref, Span: span}, nil
}

func (p *parser) parseEnumDecl(pub bool) (ast.Decl, error) {
	span := p.advance().Span
	nameTok, err := p.expect(lexer.Ident, "enum name")
	if err != nil {
		return nil, err
	}
	tparams, err := p.parseTypeParams()
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(lexer.LBrace, "in enum body"); err != nil {
		return nil, err
	}
	var variants []ast.EnumVariant
	for !p.check(lexer.RBrace) {
		vTok, err := p.expect(lexer.Ident, "enum variant")
		if err != nil {
			return nil, err
		}
		variant := ast.EnumVariant{Name: vTok.Lexeme, Span: vTok.Span}
		if p.match(lexer.LParen) {
			for !p.check(lexer.RParen) {
				tr, err := p.parseTypeRef()
				if err != nil {
					return nil, err
				}
				variant.Fields = append(variant.Fields, tr)
				if !p.match(lexer.Comma) {
					break
				}
			}
			if _, err := p.expect(lexer.RParen, "closing enum variant payload"); err != nil {
				return nil, err
			}
		}
		variants = append(variants, variant)
		p.match(lexer.Comma)
	}
	if _, err := p.expect(lexer.RBrace, "closing enum"); err != nil {
		return nil, err
	}
	return &ast.EnumDecl{Pub: pub, Name: nameTok.Lexeme, TypeParams: tparams, Variants: variants, Span: span}, nil
}

func (p *parser) parseCapDecl(pub bool) (ast.Decl, error) {
	span := p.advance().Span
	nameTok, err := p.expect(lexer.Ident, "capability name")
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(lexer.LBrace, "opening capability"); err != nil {
		return nil, err
	}
	capDecl := &ast.CapDecl{Pub: pub, Name: nameTok.Lexeme, Risk: "read", Span: span}
	for !p.check(lexer.RBrace) {
		key, err := p.parseIdentOrKeywordWord()
		if err != nil {
			return nil, err
		}
		p.match(lexer.Colon)
		switch key {
		case "effect":
			val, err := p.parseDottedName()
			if err != nil {
				return nil, err
			}
			capDecl.Effect = val
		case "risk":
			val, err := p.parseIdentOrKeywordWord()
			if err != nil {
				return nil, err
			}
			capDecl.Risk = val
		case "hosts":
			list, err := p.parseStringList()
			if err != nil {
				return nil, err
			}
			capDecl.Hosts = list
		case "paths":
			list, err := p.parseStringList()
			if err != nil {
				return nil, err
			}
			capDecl.Paths = list
		case "commands":
			list, err := p.parseStringList()
			if err != nil {
				return nil, err
			}
			capDecl.Commands = list
		default:
			return nil, fmt.Errorf("%s: unknown capability field %q", p.cur().Span, key)
		}
		p.match(lexer.Comma)
	}
	if _, err := p.expect(lexer.RBrace, "closing capability"); err != nil {
		return nil, err
	}
	return capDecl, nil
}

func (p *parser) parseRoleDecl(pub bool) (ast.Decl, error) {
	span := p.advance().Span
	nameTok, err := p.expect(lexer.Ident, "role name")
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(lexer.LBrace, "opening role"); err != nil {
		return nil, err
	}
	role := &ast.RoleDecl{Pub: pub, Name: nameTok.Lexeme, Span: span}
	for !p.check(lexer.RBrace) {
		key, err := p.parseIdentOrKeywordWord()
		if err != nil {
			return nil, err
		}
		p.match(lexer.Colon)
		switch key {
		case "model":
			s, err := p.expect(lexer.String, "role model")
			if err != nil {
				return nil, err
			}
			role.Model = s.Literal
		case "fallback":
			list, err := p.parseStringList()
			if err != nil {
				return nil, err
			}
			role.Fallback = list
		case "free_only":
			if p.match(lexer.True) {
				role.FreeOnly = true
			} else if p.match(lexer.False) {
				role.FreeOnly = false
			} else {
				return nil, fmt.Errorf("%s: expected bool for free_only", p.cur().Span)
			}
		default:
			return nil, fmt.Errorf("%s: unknown role field %q", p.cur().Span, key)
		}
		p.match(lexer.Comma)
	}
	if _, err := p.expect(lexer.RBrace, "closing role"); err != nil {
		return nil, err
	}
	return role, nil
}

func (p *parser) parseAgentDecl(pub bool) (*ast.AgentDecl, error) {
	span := p.advance().Span
	nameTok, err := p.expect(lexer.Ident, "agent name")
	if err != nil {
		return nil, err
	}
	ag := &ast.AgentDecl{Pub: pub, Name: nameTok.Lexeme, Memory: true, Span: span}
	if p.match(lexer.Using) {
		roleName, err := p.parseDottedName()
		if err != nil {
			return nil, err
		}
		ag.Role = strings.TrimPrefix(roleName, "role.")
	}
	if p.match(lexer.With) {
		caps, err := p.parseIdentList()
		if err != nil {
			return nil, err
		}
		ag.Caps = caps
	}
	if p.match(lexer.LBrace) {
		for !p.check(lexer.RBrace) {
			key, err := p.parseIdentOrKeywordWord()
			if err != nil {
				return nil, err
			}
			p.match(lexer.Colon)
			switch key {
			case "instructions":
				s, err := p.expect(lexer.String, "agent instructions")
				if err != nil {
					return nil, err
				}
				ag.Instructions = s.Literal
			case "memory":
				if p.match(lexer.True) {
					ag.Memory = true
				} else if p.match(lexer.False) {
					ag.Memory = false
				} else {
					return nil, fmt.Errorf("%s: expected bool for agent memory", p.cur().Span)
				}
			default:
				return nil, fmt.Errorf("%s: unknown agent field %q", p.cur().Span, key)
			}
			p.match(lexer.Comma)
		}
		if _, err := p.expect(lexer.RBrace, "closing agent"); err != nil {
			return nil, err
		}
	}
	return ag, nil
}

func (p *parser) parseBudgetDecl(pub bool) (ast.Decl, error) {
	span := p.advance().Span
	nameTok, err := p.expectIdent("budget name")
	if err != nil {
		return nil, err
	}
	spec, err := p.parseBudgetSpec(nameTok.Lexeme)
	if err != nil {
		return nil, err
	}
	return &ast.BudgetDecl{Pub: pub, Spec: spec, Span: span}, nil
}

func (p *parser) parseBudgetSpec(name string) (ast.BudgetSpec, error) {
	span := p.cur().Span
	if !p.check(lexer.LBrace) {
		ref, err := p.parseDottedName()
		if err != nil {
			return ast.BudgetSpec{}, err
		}
		return ast.BudgetSpec{Ref: strings.TrimPrefix(ref, "budget."), Span: span}, nil
	}
	p.advance()
	spec := ast.BudgetSpec{Name: name, Span: span}
	for !p.check(lexer.RBrace) {
		key, err := p.parseIdentOrKeywordWord()
		if err != nil {
			return ast.BudgetSpec{}, err
		}
		p.match(lexer.Colon)
		switch key {
		case "calls":
			v, err := p.parseInt()
			if err != nil {
				return ast.BudgetSpec{}, err
			}
			spec.Calls = v
		case "nodes":
			v, err := p.parseInt()
			if err != nil {
				return ast.BudgetSpec{}, err
			}
			spec.Nodes = v
		case "concurrency":
			v, err := p.parseInt()
			if err != nil {
				return ast.BudgetSpec{}, err
			}
			spec.Concurrency = v
		case "cost":
			v, err := p.parseNumber()
			if err != nil {
				return ast.BudgetSpec{}, err
			}
			if p.check(lexer.Ident) && p.cur().Lexeme == "USD" {
				p.advance()
			}
			spec.CostUSD = v
			spec.HasCost = true
		case "wall":
			d, err := p.parseDurationMS()
			if err != nil {
				return ast.BudgetSpec{}, err
			}
			spec.WallMS = d
		default:
			return ast.BudgetSpec{}, fmt.Errorf("%s: unknown budget field %q", p.cur().Span, key)
		}
		p.match(lexer.Comma)
	}
	if _, err := p.expect(lexer.RBrace, "closing budget"); err != nil {
		return ast.BudgetSpec{}, err
	}
	return spec, nil
}

func (p *parser) parseFuncOrWorkflow(pub, speculatable bool) (ast.Decl, error) {
	tok := p.advance()
	fn := &ast.FuncDecl{
		Pub:          pub,
		Effectful:    tok.Kind == lexer.Fx || tok.Kind == lexer.Workflow,
		Speculatable: speculatable,
		Workflow:     tok.Kind == lexer.Workflow,
		Span:         tok.Span,
	}
	nameTok, err := p.expectIdent("function name")
	if err != nil {
		return nil, err
	}
	fn.Name = nameTok.Lexeme
	tparams, err := p.parseTypeParams()
	if err != nil {
		return nil, err
	}
	fn.TypeParams = tparams
	if _, err := p.expect(lexer.LParen, "before parameter list"); err != nil {
		return nil, err
	}
	for !p.check(lexer.RParen) {
		pn, err := p.expectIdent("parameter name")
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(lexer.Colon, "after parameter name"); err != nil {
			return nil, err
		}
		pt, err := p.parseTypeRef()
		if err != nil {
			return nil, err
		}
		fn.Params = append(fn.Params, ast.Param{Name: pn.Lexeme, Type: pt, Span: pn.Span})
		if !p.match(lexer.Comma) {
			break
		}
	}
	if _, err := p.expect(lexer.RParen, "after parameter list"); err != nil {
		return nil, err
	}
	if p.match(lexer.Arrow) {
		rt, err := p.parseTypeRef()
		if err != nil {
			return nil, err
		}
		fn.ReturnType = rt
	} else {
		fn.ReturnType = ast.TypeRef{Name: "Void", Span: tok.Span}
	}
	if p.match(lexer.With) {
		caps, err := p.parseIdentList()
		if err != nil {
			return nil, err
		}
		fn.Caps = caps
	}
	if p.match(lexer.Within) {
		spec, err := p.parseBudgetSpec("")
		if err != nil {
			return nil, err
		}
		fn.Budget = &spec
	}
	if p.match(lexer.LBrace) {
		fn.HasBody = true
		for p.check(lexer.Agent) && p.peekKind(1) != lexer.Dot {
			ag, err := p.parseAgentDecl(false)
			if err != nil {
				return nil, err
			}
			fn.Agents = append(fn.Agents, *ag)
		}
		stmts, err := p.parseBlockBody()
		if err != nil {
			return nil, err
		}
		fn.Body = stmts
		if _, err := p.expect(lexer.RBrace, "closing body"); err != nil {
			return nil, err
		}
	}
	return fn, nil
}

func (p *parser) parseBlockBody() ([]ast.Stmt, error) {
	prevNoEmpty := p.noEmptyStructLit
	p.noEmptyStructLit = false
	defer func() { p.noEmptyStructLit = prevNoEmpty }()
	var stmts []ast.Stmt
	for !p.check(lexer.RBrace) && !p.check(lexer.EOF) {
		st, err := p.parseStmt()
		if err != nil {
			return nil, err
		}
		stmts = append(stmts, st)
	}
	return stmts, nil
}

func (p *parser) parseStmt() (ast.Stmt, error) {
	if p.check(lexer.Let) {
		span := p.advance().Span
		nameTok, err := p.expectIdent("in let binding")
		if err != nil {
			return nil, err
		}
		var typeAnn *ast.TypeRef
		if p.match(lexer.Colon) {
			tr, err := p.parseTypeRef()
			if err != nil {
				return nil, err
			}
			typeAnn = &tr
		}
		if _, err := p.expect(lexer.Assign, "in let binding"); err != nil {
			return nil, err
		}
		val, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		mod, err := p.parseModifiers()
		if err != nil {
			return nil, err
		}
		return &ast.LetStmt{Name: nameTok.Lexeme, Type: typeAnn, Value: val, Mod: mod, Span: span}, nil
	}
	if p.check(lexer.For) {
		span := p.advance().Span
		firstTok, err := p.expectIdent("loop variable")
		if err != nil {
			return nil, err
		}
		idxName := ""
		varName := firstTok.Lexeme
		if p.match(lexer.Comma) {
			secondTok, err := p.expectIdent("loop element variable")
			if err != nil {
				return nil, err
			}
			idxName = varName
			varName = secondTok.Lexeme
		}
		if _, err := p.expect(lexer.In, "after loop variable"); err != nil {
			return nil, err
		}
		prevNoEmpty := p.noEmptyStructLit
		p.noEmptyStructLit = true
		iterExpr, err := p.parseExpr()
		p.noEmptyStructLit = prevNoEmpty
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(lexer.LBrace, "opening for body"); err != nil {
			return nil, err
		}
		body, err := p.parseBlockBody()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(lexer.RBrace, "closing for body"); err != nil {
			return nil, err
		}
		return &ast.ForStmt{IndexName: idxName, VarName: varName, Iterable: iterExpr, Body: body, Span: span}, nil
	}
	if p.check(lexer.While) {
		span := p.advance().Span
		prevNoEmpty := p.noEmptyStructLit
		p.noEmptyStructLit = true
		cond, err := p.parseExpr()
		p.noEmptyStructLit = prevNoEmpty
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(lexer.LBrace, "opening while body"); err != nil {
			return nil, err
		}
		body, err := p.parseBlockBody()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(lexer.RBrace, "closing while body"); err != nil {
			return nil, err
		}
		return &ast.WhileStmt{Cond: cond, Body: body, Span: span}, nil
	}
	if p.check(lexer.Break) {
		return &ast.BreakStmt{Span: p.advance().Span}, nil
	}
	if p.check(lexer.Continue) && !isAssignToken(p.peekKind(1)) {
		return &ast.ContinueStmt{Span: p.advance().Span}, nil
	}
	if p.check(lexer.Return) {
		span := p.advance().Span
		var val ast.Expr
		if !p.check(lexer.RBrace) {
			v, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			val = v
		}
		return &ast.ReturnStmt{Value: val, Span: span}, nil
	}
	if p.check(lexer.Require) {
		span := p.advance().Span
		if _, err := p.expect(lexer.Approval, "after require"); err != nil {
			return nil, err
		}
		if _, err := p.expect(lexer.LParen, "before approval reason"); err != nil {
			return nil, err
		}
		reason, err := p.expect(lexer.String, "approval reason")
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(lexer.RParen, "after approval reason"); err != nil {
			return nil, err
		}
		var target string
		if p.match(lexer.For) {
			target, err = p.parseDottedName()
			if err != nil {
				return nil, err
			}
		}
		return &ast.RequireApprovalStmt{Reason: reason.Literal, Target: target, Span: span}, nil
	}

	expr, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if isAssignToken(p.cur().Kind) {
		opTok := p.advance()
		rhs, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		compOp := ""
		switch opTok.Kind {
		case lexer.PlusAssign:
			compOp = "+"
		case lexer.MinusAssign:
			compOp = "-"
		case lexer.StarAssign:
			compOp = "*"
		case lexer.SlashAssign:
			compOp = "/"
		}
		val := rhs
		if compOp != "" {
			val = &ast.BinaryExpr{Op: compOp, Left: expr, Right: rhs, Span: opTok.Span}
		}
		switch lhs := expr.(type) {
		case *ast.IdentExpr:
			return &ast.AssignStmt{Name: lhs.Name, Value: val, Span: opTok.Span}, nil
		case *ast.IndexExpr:
			return &ast.IndexAssignStmt{Target: lhs.Target, Index: lhs.Index, Value: val, Span: opTok.Span}, nil
		case *ast.FieldExpr:
			return &ast.FieldAssignStmt{Target: lhs.Target, Field: lhs.Field, Value: val, Span: opTok.Span}, nil
		default:
			return nil, fmt.Errorf("%s: invalid assignment target", opTok.Span)
		}
	}
	mod, err := p.parseModifiers()
	if err != nil {
		return nil, err
	}
	return &ast.ExprStmt{Expr: expr, Mod: mod, Span: expr.GetSpan()}, nil
}

func isAssignToken(k lexer.Kind) bool {
	switch k {
	case lexer.Assign, lexer.PlusAssign, lexer.MinusAssign, lexer.StarAssign, lexer.SlashAssign:
		return true
	default:
		return false
	}
}

func (p *parser) parseModifiers() (ast.Modifiers, error) {
	var mod ast.Modifiers
	for p.check(lexer.When) || p.check(lexer.Retry) || p.check(lexer.Backoff) || p.check(lexer.Timeout) || p.check(lexer.On) {
		switch p.cur().Kind {
		case lexer.When:
			p.advance()
			cond, err := p.parseExpr()
			if err != nil {
				return mod, err
			}
			mod.When = cond
		case lexer.Retry:
			p.advance()
			n, err := p.parseInt()
			if err != nil {
				return mod, err
			}
			mod.Retry = n
		case lexer.Backoff:
			p.advance()
			d, err := p.parseDurationMS()
			if err != nil {
				return mod, err
			}
			mod.BackoffMS = d
		case lexer.Timeout:
			p.advance()
			d, err := p.parseDurationMS()
			if err != nil {
				return mod, err
			}
			mod.TimeoutMS = d
		case lexer.On:
			p.advance()
			if _, err := p.expect(lexer.Failure, "after on"); err != nil {
				return mod, err
			}
			if p.match(lexer.Stop) {
				mod.OnFailure = "stop"
			} else if p.match(lexer.Continue) {
				mod.OnFailure = "continue"
			} else {
				return mod, fmt.Errorf("%s: expected stop or continue after on failure", p.cur().Span)
			}
		}
	}
	return mod, nil
}

func (p *parser) parseExpr() (ast.Expr, error) {
	return p.parsePipe()
}

func (p *parser) parsePipe() (ast.Expr, error) {
	left, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	for p.match(lexer.Pipe) {
		right, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if call, ok := right.(*ast.CallExpr); ok {
			call.Args = append([]ast.Expr{left}, call.Args...)
			left = call
		} else {
			left = &ast.CallExpr{Callee: right, Args: []ast.Expr{left}, Span: right.GetSpan()}
		}
	}
	return left, nil
}

func (p *parser) parseOr() (ast.Expr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.match(lexer.Or) || p.match(lexer.PipePipe) {
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = &ast.BinaryExpr{Op: "||", Left: left, Right: right, Span: left.GetSpan()}
	}
	return left, nil
}

func (p *parser) parseAnd() (ast.Expr, error) {
	left, err := p.parseEq()
	if err != nil {
		return nil, err
	}
	for p.match(lexer.And) || p.match(lexer.AmpAmp) {
		right, err := p.parseEq()
		if err != nil {
			return nil, err
		}
		left = &ast.BinaryExpr{Op: "&&", Left: left, Right: right, Span: left.GetSpan()}
	}
	return left, nil
}

func (p *parser) parseEq() (ast.Expr, error) {
	left, err := p.parseIn()
	if err != nil {
		return nil, err
	}
	for p.check(lexer.Eq) || p.check(lexer.Neq) {
		op := p.advance().Lexeme
		right, err := p.parseIn()
		if err != nil {
			return nil, err
		}
		left = &ast.BinaryExpr{Op: op, Left: left, Right: right, Span: left.GetSpan()}
	}
	return left, nil
}

func (p *parser) parseIn() (ast.Expr, error) {
	left, err := p.parseCmp()
	if err != nil {
		return nil, err
	}
	for p.match(lexer.In) {
		right, err := p.parseCmp()
		if err != nil {
			return nil, err
		}
		left = &ast.BinaryExpr{Op: "in", Left: left, Right: right, Span: left.GetSpan()}
	}
	return left, nil
}

func (p *parser) parseCmp() (ast.Expr, error) {
	left, err := p.parseRange()
	if err != nil {
		return nil, err
	}
	for p.check(lexer.Lt) || p.check(lexer.Lte) || p.check(lexer.Gt) || p.check(lexer.Gte) {
		op := p.advance().Lexeme
		right, err := p.parseRange()
		if err != nil {
			return nil, err
		}
		left = &ast.BinaryExpr{Op: op, Left: left, Right: right, Span: left.GetSpan()}
	}
	return left, nil
}

func (p *parser) parseRange() (ast.Expr, error) {
	left, err := p.parseAdd()
	if err != nil {
		return nil, err
	}
	if p.check(lexer.DotDot) || p.check(lexer.DotDotEq) {
		op := p.advance().Lexeme
		right, err := p.parseAdd()
		if err != nil {
			return nil, err
		}
		return &ast.BinaryExpr{Op: op, Left: left, Right: right, Span: left.GetSpan()}, nil
	}
	return left, nil
}

func (p *parser) parseAdd() (ast.Expr, error) {
	left, err := p.parseMul()
	if err != nil {
		return nil, err
	}
	for p.check(lexer.Plus) || p.check(lexer.Minus) {
		op := p.advance().Lexeme
		right, err := p.parseMul()
		if err != nil {
			return nil, err
		}
		left = &ast.BinaryExpr{Op: op, Left: left, Right: right, Span: left.GetSpan()}
	}
	return left, nil
}

func (p *parser) parseMul() (ast.Expr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.check(lexer.Star) || p.check(lexer.Slash) || p.check(lexer.Pct) {
		op := p.advance().Lexeme
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = &ast.BinaryExpr{Op: op, Left: left, Right: right, Span: left.GetSpan()}
	}
	return left, nil
}

func (p *parser) parseUnary() (ast.Expr, error) {
	if p.check(lexer.Minus) || p.check(lexer.Not) || p.check(lexer.Bang) {
		tok := p.advance()
		op := tok.Lexeme
		if tok.Kind == lexer.Not {
			op = "!"
		}
		inner, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return &ast.UnaryExpr{Op: op, Expr: inner, Span: tok.Span}, nil
	}
	return p.parsePostfix()
}

func (p *parser) parsePostfix() (ast.Expr, error) {
	expr, err := p.parsePrimary()
	if err != nil {
		return nil, err
	}
	for {
		if p.match(lexer.Dot) {
			name, err := p.parseIdentOrKeywordWord()
			if err != nil {
				return nil, err
			}
			expr = &ast.FieldExpr{Target: expr, Field: name, Span: expr.GetSpan()}
			continue
		}
		if p.check(lexer.LParen) && (p.pos == 0 || p.cur().Span.Line == p.tokens[p.pos-1].Span.Line) {
			p.advance()
			prevGuard := p.inMatchGuard
			prevNoEmpty := p.noEmptyStructLit
			p.inMatchGuard = false
			p.noEmptyStructLit = false
			var args []ast.Expr
			for !p.check(lexer.RParen) {
				arg, err := p.parseExpr()
				if err != nil {
					p.inMatchGuard = prevGuard
					p.noEmptyStructLit = prevNoEmpty
					return nil, err
				}
				args = append(args, arg)
				if !p.match(lexer.Comma) {
					break
				}
			}
			p.inMatchGuard = prevGuard
			p.noEmptyStructLit = prevNoEmpty
			if _, err := p.expect(lexer.RParen, "closing call arguments"); err != nil {
				return nil, err
			}
			expr = &ast.CallExpr{Callee: expr, Args: args, Span: expr.GetSpan()}
			continue
		}
		if p.check(lexer.LBracket) && (p.pos == 0 || p.cur().Span.Line == p.tokens[p.pos-1].Span.Line) {
			p.advance()
			prevGuard := p.inMatchGuard
			prevNoEmpty := p.noEmptyStructLit
			p.inMatchGuard = false
			p.noEmptyStructLit = false
			idx, err := p.parseExpr()
			p.inMatchGuard = prevGuard
			p.noEmptyStructLit = prevNoEmpty
			if err != nil {
				return nil, err
			}
			if _, err := p.expect(lexer.RBracket, "closing index"); err != nil {
				return nil, err
			}
			expr = &ast.IndexExpr{Target: expr, Index: idx, Span: expr.GetSpan()}
			continue
		}
		if p.check(lexer.LBrace) && (p.pos == 0 || p.cur().Span.Line == p.tokens[p.pos-1].Span.Line) {
			if typeName, ok := flattenStructTarget(expr); ok {
				looksLikeStructLit := (p.peekKind(1) == lexer.RBrace && !p.noEmptyStructLit) ||
					(isWordKind(p.peekKind(1)) && p.peekKind(2) == lexer.Colon)
				if looksLikeStructLit {
					fields, err := p.parseStructFields()
					if err != nil {
						return nil, err
					}
					expr = &ast.StructExpr{TypeName: typeName, Fields: fields, Span: expr.GetSpan()}
					continue
				}
			}
		}
		if p.check(lexer.Question) && (p.pos == 0 || p.cur().Span.Line == p.tokens[p.pos-1].Span.Line) {
			qTok := p.advance()
			expr = &ast.TryExpr{Target: expr, Span: qTok.Span}
			continue
		}
		break
	}
	return expr, nil
}

func (p *parser) parseStructFields() ([]ast.StructFieldInit, error) {
	if _, err := p.expect(lexer.LBrace, "opening struct literal"); err != nil {
		return nil, err
	}
	prevNoEmpty := p.noEmptyStructLit
	p.noEmptyStructLit = false
	defer func() { p.noEmptyStructLit = prevNoEmpty }()
	var fields []ast.StructFieldInit
	for !p.check(lexer.RBrace) {
		fnTok, err := p.parseStructFieldKey("struct field")
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(lexer.Colon, "after struct field"); err != nil {
			return nil, err
		}
		val, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		fields = append(fields, ast.StructFieldInit{Name: fnTok.Lexeme, Value: val})
		p.match(lexer.Comma)
	}
	if _, err := p.expect(lexer.RBrace, "closing struct literal"); err != nil {
		return nil, err
	}
	return fields, nil
}

func (p *parser) parsePrimary() (ast.Expr, error) {
	tok := p.cur()
	switch tok.Kind {
	case lexer.Int:
		p.advance()
		v, err := strconv.ParseInt(tok.Lexeme, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid integer %q", tok.Span, tok.Lexeme)
		}
		return &ast.LiteralExpr{Kind: "int", Value: v, Span: tok.Span}, nil
	case lexer.Float:
		p.advance()
		v, err := strconv.ParseFloat(tok.Lexeme, 64)
		if err != nil {
			return nil, fmt.Errorf("%s: invalid float %q", tok.Span, tok.Lexeme)
		}
		return &ast.LiteralExpr{Kind: "float", Value: v, Span: tok.Span}, nil
	case lexer.String:
		p.advance()
		return p.parseStringToken(tok)
	case lexer.Duration:
		p.advance()
		ms, err := parseDurationLexeme(tok.Lexeme)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", tok.Span, err)
		}
		return &ast.LiteralExpr{Kind: "duration", Value: ms, Span: tok.Span}, nil
	case lexer.True, lexer.False:
		p.advance()
		return &ast.LiteralExpr{Kind: "bool", Value: tok.Kind == lexer.True, Span: tok.Span}, nil
	case lexer.LParen:
		prevGuard := p.inMatchGuard
		prevNoEmpty := p.noEmptyStructLit
		p.inMatchGuard = false
		p.noEmptyStructLit = false
		if lam, ok, err := p.tryParseLambda(); err != nil {
			p.inMatchGuard = prevGuard
			p.noEmptyStructLit = prevNoEmpty
			return nil, err
		} else if ok {
			p.inMatchGuard = prevGuard
			p.noEmptyStructLit = prevNoEmpty
			return lam, nil
		}
		p.advance()
		inner, err := p.parseExpr()
		p.inMatchGuard = prevGuard
		p.noEmptyStructLit = prevNoEmpty
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(lexer.RParen, "closing expression"); err != nil {
			return nil, err
		}
		return inner, nil
	case lexer.LBrace:
		return p.parseMapLiteral()
	case lexer.LBracket:
		span := p.advance().Span
		prevGuard := p.inMatchGuard
		prevNoEmpty := p.noEmptyStructLit
		p.inMatchGuard = false
		p.noEmptyStructLit = false
		var items []ast.Expr
		for !p.check(lexer.RBracket) {
			it, err := p.parseExpr()
			if err != nil {
				p.inMatchGuard = prevGuard
				p.noEmptyStructLit = prevNoEmpty
				return nil, err
			}
			items = append(items, it)
			if !p.match(lexer.Comma) {
				break
			}
		}
		p.inMatchGuard = prevGuard
		p.noEmptyStructLit = prevNoEmpty
		if _, err := p.expect(lexer.RBracket, "closing list literal"); err != nil {
			return nil, err
		}
		return &ast.ListExpr{Items: items, Span: span}, nil
	case lexer.Verify:
		span := p.advance().Span
		if _, err := p.expect(lexer.LParen, "before verify argument"); err != nil {
			return nil, err
		}
		target, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(lexer.RParen, "after verify argument"); err != nil {
			return nil, err
		}
		return &ast.VerifyExpr{Target: target, Span: span}, nil
	case lexer.If:
		return p.parseIfExpr()
	case lexer.Match:
		return p.parseMatchExpr()
	default:
		if tok.Kind == lexer.Ident || isSoftKeyword(tok.Kind) {
			if !p.inMatchGuard && p.peekKind(1) == lexer.FatArrow {
				return p.parseSingleParamLambda()
			}
			p.advance()
			return &ast.IdentExpr{Name: tok.Lexeme, Span: tok.Span}, nil
		}
		return nil, fmt.Errorf("%s: unexpected token in expression: %s (%q)", tok.Span, tok.Kind, tok.Lexeme)
	}
}

func (p *parser) parseIfExpr() (ast.Expr, error) {
	span := p.advance().Span
	prevNoEmpty := p.noEmptyStructLit
	p.noEmptyStructLit = true
	cond, err := p.parseExpr()
	p.noEmptyStructLit = prevNoEmpty
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(lexer.LBrace, "opening if branch"); err != nil {
		return nil, err
	}
	thenStmts, err := p.parseBlockBody()
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(lexer.RBrace, "closing if branch"); err != nil {
		return nil, err
	}
	var elseStmts []ast.Stmt
	if p.match(lexer.Else) {
		if p.check(lexer.If) {
			nested, err := p.parseIfExpr()
			if err != nil {
				return nil, err
			}
			elseStmts = []ast.Stmt{&ast.ExprStmt{Expr: nested, Span: nested.GetSpan()}}
		} else {
			if _, err := p.expect(lexer.LBrace, "opening else branch"); err != nil {
				return nil, err
			}
			elseStmts, err = p.parseBlockBody()
			if err != nil {
				return nil, err
			}
			if _, err := p.expect(lexer.RBrace, "closing else branch"); err != nil {
				return nil, err
			}
		}
	}
	return &ast.IfExpr{Cond: cond, Then: thenStmts, Else: elseStmts, Span: span}, nil
}

func (p *parser) parseMatchExpr() (ast.Expr, error) {
	span := p.advance().Span
	prevNoEmpty := p.noEmptyStructLit
	p.noEmptyStructLit = true
	subj, err := p.parseExpr()
	p.noEmptyStructLit = prevNoEmpty
	if err != nil {
		return nil, err
	}
	if _, err := p.expect(lexer.LBrace, "opening match"); err != nil {
		return nil, err
	}
	var arms []ast.MatchArm
	for !p.check(lexer.RBrace) {
		arm, err := p.parseMatchArm()
		if err != nil {
			return nil, err
		}
		arms = append(arms, arm)
		p.match(lexer.Comma)
	}
	if _, err := p.expect(lexer.RBrace, "closing match"); err != nil {
		return nil, err
	}
	return &ast.MatchExpr{Subject: subj, Arms: arms, Span: span}, nil
}

func (p *parser) parseMatchArm() (ast.MatchArm, error) {
	tok := p.cur()
	arm := ast.MatchArm{Span: tok.Span}

	switch tok.Kind {
	case lexer.String:
		p.advance()
		arm.Pattern = tok.Literal
		arm.LitKind = "string"
	case lexer.Int:
		p.advance()
		arm.Pattern = tok.Lexeme
		arm.LitKind = "int"
	case lexer.Float:
		p.advance()
		arm.Pattern = tok.Lexeme
		arm.LitKind = "float"
	case lexer.Minus:
		p.advance()
		numTok := p.cur()
		switch numTok.Kind {
		case lexer.Int:
			p.advance()
			arm.Pattern = "-" + numTok.Lexeme
			arm.LitKind = "int"
		case lexer.Float:
			p.advance()
			arm.Pattern = "-" + numTok.Lexeme
			arm.LitKind = "float"
		default:
			return arm, fmt.Errorf("%s: expected numeric literal after '-' in match pattern, got %s (%q)", numTok.Span, numTok.Kind, numTok.Lexeme)
		}
	case lexer.True, lexer.False:
		p.advance()
		arm.Pattern = tok.Lexeme
		arm.LitKind = "bool"
	default:
		first, err := p.expectIdent("match pattern")
		if err != nil {
			return arm, err
		}
		parts := []string{first.Lexeme}
		for p.match(lexer.Dot) {
			nextTok, err := p.expectIdent("enum variant pattern")
			if err != nil {
				return arm, err
			}
			parts = append(parts, nextTok.Lexeme)
		}
		if len(parts) > 1 {
			arm.EnumName = strings.Join(parts[:len(parts)-1], ".")
			arm.Pattern = parts[len(parts)-1]
		} else {
			arm.Pattern = parts[0]
		}
		if p.match(lexer.LParen) {
			for !p.check(lexer.RParen) {
				bTok, err := p.expectIdent("match pattern binding")
				if err != nil {
					return arm, err
				}
				arm.Binds = append(arm.Binds, bTok.Lexeme)
				if !p.match(lexer.Comma) {
					break
				}
			}
			if _, err := p.expect(lexer.RParen, "closing match pattern binding"); err != nil {
				return arm, err
			}
			if len(arm.Binds) > 0 {
				arm.Bind = arm.Binds[0]
			}
		}
	}

	if p.match(lexer.When) {
		prevGuard := p.inMatchGuard
		prevNoEmpty := p.noEmptyStructLit
		p.inMatchGuard = true
		p.noEmptyStructLit = true
		guard, err := p.parseExpr()
		p.inMatchGuard = prevGuard
		p.noEmptyStructLit = prevNoEmpty
		if err != nil {
			return arm, err
		}
		arm.Guard = guard
	}
	if _, err := p.expect(lexer.FatArrow, "in match arm"); err != nil {
		return arm, err
	}
	if p.match(lexer.LBrace) {
		stmts, err := p.parseBlockBody()
		if err != nil {
			return arm, err
		}
		if _, err := p.expect(lexer.RBrace, "closing match arm block"); err != nil {
			return arm, err
		}
		arm.Stmts = stmts
	} else {
		body, err := p.parseExpr()
		if err != nil {
			return arm, err
		}
		arm.Body = body
	}
	return arm, nil
}

func (p *parser) parseMapLiteral() (ast.Expr, error) {
	span := p.advance().Span
	prevNoEmpty := p.noEmptyStructLit
	p.noEmptyStructLit = false
	defer func() { p.noEmptyStructLit = prevNoEmpty }()
	if p.match(lexer.Colon) {
		if _, err := p.expect(lexer.RBrace, "closing empty map literal"); err != nil {
			return nil, err
		}
		return &ast.MapExpr{Span: span}, nil
	}
	var entries []ast.MapEntry
	for !p.check(lexer.RBrace) {
		k, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(lexer.Colon, "between map key and value"); err != nil {
			return nil, err
		}
		v, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		entries = append(entries, ast.MapEntry{Key: k, Value: v})
		if !p.match(lexer.Comma) {
			break
		}
	}
	if _, err := p.expect(lexer.RBrace, "closing map literal"); err != nil {
		return nil, err
	}
	return &ast.MapExpr{Entries: entries, Span: span}, nil
}

func (p *parser) parseSingleParamLambda() (ast.Expr, error) {
	tok := p.advance()
	p.advance() // =>
	body, err := p.parseLambdaBody()
	if err != nil {
		return nil, err
	}
	return &ast.LambdaExpr{
		Params: []ast.Param{{Name: tok.Lexeme, Span: tok.Span}},
		Body:   body,
		Span:   tok.Span,
	}, nil
}

func (p *parser) tryParseLambda() (ast.Expr, bool, error) {
	saved := p.pos
	span := p.advance().Span // consume '('
	var params []ast.Param
	for !p.check(lexer.RParen) {
		pn, err := p.expectIdent("lambda parameter")
		if err != nil {
			p.pos = saved
			return nil, false, nil
		}
		param := ast.Param{Name: pn.Lexeme, Span: pn.Span}
		if p.match(lexer.Colon) {
			tr, err := p.parseTypeRef()
			if err != nil {
				p.pos = saved
				return nil, false, nil
			}
			param.Type = tr
		}
		params = append(params, param)
		if !p.match(lexer.Comma) {
			break
		}
	}
	if !p.match(lexer.RParen) || !p.match(lexer.FatArrow) {
		p.pos = saved
		return nil, false, nil
	}
	body, err := p.parseLambdaBody()
	if err != nil {
		return nil, false, err
	}
	return &ast.LambdaExpr{Params: params, Body: body, Span: span}, true, nil
}

func (p *parser) parseLambdaBody() ([]ast.Stmt, error) {
	if p.match(lexer.LBrace) {
		stmts, err := p.parseBlockBody()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(lexer.RBrace, "closing lambda body"); err != nil {
			return nil, err
		}
		return stmts, nil
	}
	expr, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	return []ast.Stmt{&ast.ReturnStmt{Value: expr, Span: expr.GetSpan()}}, nil
}

func (p *parser) parseStringList() ([]string, error) {
	if _, err := p.expect(lexer.LBracket, "opening string list"); err != nil {
		return nil, err
	}
	var out []string
	for !p.check(lexer.RBracket) {
		s, err := p.expect(lexer.String, "list element")
		if err != nil {
			return nil, err
		}
		out = append(out, s.Literal)
		if !p.match(lexer.Comma) {
			break
		}
	}
	if _, err := p.expect(lexer.RBracket, "closing string list"); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *parser) parseIdentList() ([]string, error) {
	if _, err := p.expect(lexer.LBracket, "opening capability list"); err != nil {
		return nil, err
	}
	var out []string
	for !p.check(lexer.RBracket) {
		name, err := p.parseDottedName()
		if err != nil {
			return nil, err
		}
		out = append(out, name)
		if !p.match(lexer.Comma) {
			break
		}
	}
	if _, err := p.expect(lexer.RBracket, "closing capability list"); err != nil {
		return nil, err
	}
	return out, nil
}

func (p *parser) parseInt() (int, error) {
	tok, err := p.expect(lexer.Int, "integer literal")
	if err != nil {
		return 0, err
	}
	v, err := strconv.Atoi(tok.Lexeme)
	if err != nil {
		return 0, fmt.Errorf("%s: invalid int %q", tok.Span, tok.Lexeme)
	}
	return v, nil
}

func (p *parser) parseNumber() (float64, error) {
	tok := p.cur()
	if tok.Kind != lexer.Int && tok.Kind != lexer.Float {
		return 0, fmt.Errorf("%s: expected numeric literal, got %s", tok.Span, tok.Kind)
	}
	p.advance()
	return strconv.ParseFloat(tok.Lexeme, 64)
}

func (p *parser) parseDurationMS() (int64, error) {
	tok, err := p.expect(lexer.Duration, "duration literal (e.g. 500ms, 2s, 1m)")
	if err != nil {
		return 0, err
	}
	return parseDurationLexeme(tok.Lexeme)
}

func parseDurationLexeme(lex string) (int64, error) {
	switch {
	case strings.HasSuffix(lex, "ms"):
		v, err := strconv.ParseInt(strings.TrimSuffix(lex, "ms"), 10, 64)
		return v, err
	case strings.HasSuffix(lex, "s"):
		v, err := strconv.ParseInt(strings.TrimSuffix(lex, "s"), 10, 64)
		return v * 1000, err
	case strings.HasSuffix(lex, "m"):
		v, err := strconv.ParseInt(strings.TrimSuffix(lex, "m"), 10, 64)
		return v * 60_000, err
	case strings.HasSuffix(lex, "h"):
		v, err := strconv.ParseInt(strings.TrimSuffix(lex, "h"), 10, 64)
		return v * 3_600_000, err
	default:
		return 0, fmt.Errorf("invalid duration %q", lex)
	}
}

func (p *parser) parseStringToken(tok lexer.Token) (ast.Expr, error) {
	lex := tok.Lexeme
	if len(lex) < 2 || !strings.Contains(lex, "${") {
		return &ast.LiteralExpr{Kind: "string", Value: tok.Literal, Span: tok.Span}, nil
	}
	raw := lex[1 : len(lex)-1]
	var parts []ast.Expr
	var lit strings.Builder
	hasInterp := false

	flushLit := func() {
		if lit.Len() > 0 {
			parts = append(parts, &ast.LiteralExpr{Kind: "string", Value: lit.String(), Span: tok.Span})
			lit.Reset()
		}
	}

	i := 0
	for i < len(raw) {
		if raw[i] == '\\' && i+1 < len(raw) {
			i++
			switch raw[i] {
			case 'n':
				lit.WriteByte('\n')
			case 'r':
				lit.WriteByte('\r')
			case 't':
				lit.WriteByte('\t')
			case '"':
				lit.WriteByte('"')
			case '\\':
				lit.WriteByte('\\')
			case '$':
				lit.WriteByte('$')
			default:
				lit.WriteByte(raw[i])
			}
			i++
			continue
		}
		if raw[i] == '$' && i+1 < len(raw) && raw[i+1] == '{' {
			hasInterp = true
			flushLit()
			i += 2
			depth := 1
			inStr := false
			esc := false
			var exprBuf strings.Builder
			for i < len(raw) && depth > 0 {
				ch := raw[i]
				if inStr {
					if esc {
						exprBuf.WriteByte(ch)
						esc = false
						i++
						continue
					}
					if ch == '\\' && i+1 < len(raw) {
						if raw[i+1] == '"' {
							exprBuf.WriteByte('"')
							inStr = false
							i += 2
							continue
						}
						exprBuf.WriteByte(ch)
						esc = true
						i++
						continue
					}
					exprBuf.WriteByte(ch)
					if ch == '"' {
						inStr = false
					}
					i++
					continue
				}
				if ch == '\\' && i+1 < len(raw) && raw[i+1] == '"' {
					exprBuf.WriteByte('"')
					inStr = true
					i += 2
					continue
				}
				switch ch {
				case '"':
					exprBuf.WriteByte(ch)
					inStr = true
				case '{':
					depth++
					exprBuf.WriteByte(ch)
				case '}':
					depth--
					if depth == 0 {
						goto foundEnd
					}
					exprBuf.WriteByte(ch)
				default:
					exprBuf.WriteByte(ch)
				}
				i++
			}
		foundEnd:
			if depth != 0 {
				return nil, fmt.Errorf("%s: unterminated string interpolation ${...}", tok.Span)
			}
			exprSrc := strings.TrimSpace(exprBuf.String())
			if exprSrc == "" {
				return nil, fmt.Errorf("%s: empty string interpolation ${}", tok.Span)
			}
			subToks, err := lexer.Scan(tok.Span.File, exprSrc)
			if err != nil {
				return nil, err
			}
			for ti := range subToks {
				subToks[ti].Span.Line = tok.Span.Line
			}
			subP := &parser{kind: p.kind, tokens: subToks}
			subExpr, err := subP.parseExpr()
			if err != nil {
				return nil, err
			}
			if !subP.check(lexer.EOF) {
				return nil, fmt.Errorf("%s: unexpected token %q in string interpolation", tok.Span, subP.cur().Lexeme)
			}
			parts = append(parts, subExpr)
			i++ // consume '}'
			continue
		}
		lit.WriteByte(raw[i])
		i++
	}
	if !hasInterp {
		return &ast.LiteralExpr{Kind: "string", Value: tok.Literal, Span: tok.Span}, nil
	}
	flushLit()
	if len(parts) == 0 {
		return &ast.LiteralExpr{Kind: "string", Value: "", Span: tok.Span}, nil
	}
	return &ast.InterpStringExpr{Parts: parts, Span: tok.Span}, nil
}
