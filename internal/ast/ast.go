// Package ast defines typed abstract syntax nodes for Dyadic source files.
package ast

import (
	"github.com/DyadicOrg/dyadic-lang/internal/lexer"
	"github.com/DyadicOrg/dyadic-lang/internal/project"
)

type TypeRef struct {
	Name   string     `json:"name"`
	Args   []TypeRef  `json:"args,omitempty"`
	Fields []Field    `json:"fields,omitempty"`
	Params []TypeRef  `json:"params,omitempty"`
	Return *TypeRef   `json:"return,omitempty"`
	IsFunc bool       `json:"is_func,omitempty"`
	Span   lexer.Span `json:"span"`
}

type Field struct {
	Name string     `json:"name"`
	Type TypeRef    `json:"type"`
	Span lexer.Span `json:"span"`
}

type Param struct {
	Name string     `json:"name"`
	Type TypeRef    `json:"type"`
	Span lexer.Span `json:"span"`
}

type EnumVariant struct {
	Name   string     `json:"name"`
	Fields []TypeRef  `json:"fields,omitempty"`
	Span   lexer.Span `json:"span"`
}

type BudgetSpec struct {
	Name        string     `json:"name,omitempty"`
	Calls       int        `json:"calls,omitempty"`
	Nodes       int        `json:"nodes,omitempty"`
	Concurrency int        `json:"concurrency,omitempty"`
	CostUSD     float64    `json:"cost_usd,omitempty"`
	HasCost     bool       `json:"has_cost,omitempty"`
	WallMS      int64      `json:"wall_ms,omitempty"`
	Ref         string     `json:"ref,omitempty"`
	Span        lexer.Span `json:"span"`
}

type Modifiers struct {
	When      Expr   `json:"when,omitempty"`
	Retry     int    `json:"retry,omitempty"`
	BackoffMS int64  `json:"backoff_ms,omitempty"`
	TimeoutMS int64  `json:"timeout_ms,omitempty"`
	OnFailure string `json:"on_failure,omitempty"` // stop | continue
}

type Decl interface {
	declNode()
	GetSpan() lexer.Span
}

type ModuleFile struct {
	Path    string           `json:"path"`
	Kind    project.FileKind `json:"kind"`
	Module  string           `json:"module,omitempty"`
	System  string           `json:"system,omitempty"`
	Package *PackageHeader   `json:"package,omitempty"`
	Imports []ImportDecl     `json:"imports,omitempty"`
	Decls   []Decl           `json:"decls,omitempty"`
	Rules   []PolicyRule     `json:"rules,omitempty"`
	Mode    string           `json:"mode,omitempty"`
	Audit   string           `json:"audit,omitempty"`
}

type PackageHeader struct {
	Name     string     `json:"name"`
	Version  string     `json:"version"`
	Requires []string   `json:"requires,omitempty"`
	Span     lexer.Span `json:"span"`
}

type ImportDecl struct {
	Path string     `json:"path"`
	Span lexer.Span `json:"span"`
}

type PolicyRule struct {
	Effect string     `json:"effect"` // allow | ask | deny
	Target string     `json:"target"`
	Span   lexer.Span `json:"span"`
}

type TypeDecl struct {
	Pub        bool       `json:"pub"`
	Name       string     `json:"name"`
	TypeParams []string   `json:"type_params,omitempty"`
	Alias      TypeRef    `json:"alias"`
	Span       lexer.Span `json:"span"`
}

func (d *TypeDecl) declNode()           {}
func (d *TypeDecl) GetSpan() lexer.Span { return d.Span }

type EnumDecl struct {
	Pub        bool          `json:"pub"`
	Name       string        `json:"name"`
	TypeParams []string      `json:"type_params,omitempty"`
	Variants   []EnumVariant `json:"variants"`
	Span       lexer.Span    `json:"span"`
}

func (d *EnumDecl) declNode()           {}
func (d *EnumDecl) GetSpan() lexer.Span { return d.Span }

type CapDecl struct {
	Pub      bool       `json:"pub"`
	Name     string     `json:"name"`
	Effect   string     `json:"effect"`
	Risk     string     `json:"risk"` // read | safe | mutate | danger
	Hosts    []string   `json:"hosts,omitempty"`
	Paths    []string   `json:"paths,omitempty"`
	Commands []string   `json:"commands,omitempty"`
	Span     lexer.Span `json:"span"`
}

func (d *CapDecl) declNode()           {}
func (d *CapDecl) GetSpan() lexer.Span { return d.Span }

type RoleDecl struct {
	Pub      bool       `json:"pub"`
	Name     string     `json:"name"`
	Model    string     `json:"model"`
	Fallback []string   `json:"fallback,omitempty"`
	FreeOnly bool       `json:"free_only,omitempty"`
	Span     lexer.Span `json:"span"`
}

func (d *RoleDecl) declNode()           {}
func (d *RoleDecl) GetSpan() lexer.Span { return d.Span }

type AgentDecl struct {
	Pub          bool       `json:"pub"`
	Name         string     `json:"name"`
	Role         string     `json:"role"`
	Caps         []string   `json:"caps,omitempty"`
	Instructions string     `json:"instructions,omitempty"`
	Memory       bool       `json:"memory"`
	Span         lexer.Span `json:"span"`
}

func (d *AgentDecl) declNode()           {}
func (d *AgentDecl) GetSpan() lexer.Span { return d.Span }

type BudgetDecl struct {
	Pub  bool       `json:"pub"`
	Spec BudgetSpec `json:"spec"`
	Span lexer.Span `json:"span"`
}

func (d *BudgetDecl) declNode()           {}
func (d *BudgetDecl) GetSpan() lexer.Span { return d.Span }

type FuncDecl struct {
	Pub          bool        `json:"pub"`
	Effectful    bool        `json:"effectful"`
	Speculatable bool        `json:"speculatable"`
	Workflow     bool        `json:"workflow"`
	Name         string      `json:"name"`
	TypeParams   []string    `json:"type_params,omitempty"`
	Params       []Param     `json:"params,omitempty"`
	ReturnType   TypeRef     `json:"return_type"`
	Caps         []string    `json:"caps,omitempty"`
	Budget       *BudgetSpec `json:"budget,omitempty"`
	Agents       []AgentDecl `json:"agents,omitempty"`
	Body         []Stmt      `json:"body,omitempty"`
	HasBody      bool        `json:"has_body"`
	Span         lexer.Span  `json:"span"`
}

func (d *FuncDecl) declNode()           {}
func (d *FuncDecl) GetSpan() lexer.Span { return d.Span }

type TestDecl struct {
	Name string     `json:"name"`
	Body []Stmt     `json:"body,omitempty"`
	Span lexer.Span `json:"span"`
}

func (d *TestDecl) declNode()           {}
func (d *TestDecl) GetSpan() lexer.Span { return d.Span }

type Stmt interface {
	stmtNode()
	GetSpan() lexer.Span
}

type LetStmt struct {
	Name  string     `json:"name"`
	Type  *TypeRef   `json:"type,omitempty"`
	Value Expr       `json:"value"`
	Mod   Modifiers  `json:"mod,omitempty"`
	Span  lexer.Span `json:"span"`
}

func (s *LetStmt) stmtNode()           {}
func (s *LetStmt) GetSpan() lexer.Span { return s.Span }

type AssignStmt struct {
	Name  string     `json:"name"`
	Value Expr       `json:"value"`
	Span  lexer.Span `json:"span"`
}

func (s *AssignStmt) stmtNode()           {}
func (s *AssignStmt) GetSpan() lexer.Span { return s.Span }

type ForStmt struct {
	IndexName string     `json:"index_name,omitempty"`
	VarName   string     `json:"var_name"`
	Iterable  Expr       `json:"iterable"`
	Body      []Stmt     `json:"body,omitempty"`
	Span      lexer.Span `json:"span"`
}

func (s *ForStmt) stmtNode()           {}
func (s *ForStmt) GetSpan() lexer.Span { return s.Span }

type WhileStmt struct {
	Cond Expr       `json:"cond"`
	Body []Stmt     `json:"body,omitempty"`
	Span lexer.Span `json:"span"`
}

func (s *WhileStmt) stmtNode()           {}
func (s *WhileStmt) GetSpan() lexer.Span { return s.Span }

type BreakStmt struct {
	Span lexer.Span `json:"span"`
}

func (s *BreakStmt) stmtNode()           {}
func (s *BreakStmt) GetSpan() lexer.Span { return s.Span }

type ContinueStmt struct {
	Span lexer.Span `json:"span"`
}

func (s *ContinueStmt) stmtNode()           {}
func (s *ContinueStmt) GetSpan() lexer.Span { return s.Span }

type IndexAssignStmt struct {
	Target Expr       `json:"target"`
	Index  Expr       `json:"index"`
	Value  Expr       `json:"value"`
	Span   lexer.Span `json:"span"`
}

func (s *IndexAssignStmt) stmtNode()           {}
func (s *IndexAssignStmt) GetSpan() lexer.Span { return s.Span }

type FieldAssignStmt struct {
	Target Expr       `json:"target"`
	Field  string     `json:"field"`
	Value  Expr       `json:"value"`
	Span   lexer.Span `json:"span"`
}

func (s *FieldAssignStmt) stmtNode()           {}
func (s *FieldAssignStmt) GetSpan() lexer.Span { return s.Span }

type ReturnStmt struct {
	Value Expr       `json:"value"`
	Span  lexer.Span `json:"span"`
}

func (s *ReturnStmt) stmtNode()           {}
func (s *ReturnStmt) GetSpan() lexer.Span { return s.Span }

type RequireApprovalStmt struct {
	Reason string     `json:"reason"`
	Target string     `json:"target"`
	Span   lexer.Span `json:"span"`
}

func (s *RequireApprovalStmt) stmtNode()           {}
func (s *RequireApprovalStmt) GetSpan() lexer.Span { return s.Span }

type ExprStmt struct {
	Expr Expr       `json:"expr"`
	Mod  Modifiers  `json:"mod,omitempty"`
	Span lexer.Span `json:"span"`
}

func (s *ExprStmt) stmtNode()           {}
func (s *ExprStmt) GetSpan() lexer.Span { return s.Span }

type Expr interface {
	exprNode()
	GetSpan() lexer.Span
}

type LiteralExpr struct {
	Kind  string     `json:"kind"` // int | float | string | bool | duration
	Value any        `json:"value"`
	Span  lexer.Span `json:"span"`
}

func (e *LiteralExpr) exprNode()           {}
func (e *LiteralExpr) GetSpan() lexer.Span { return e.Span }

type InterpStringExpr struct {
	Parts []Expr     `json:"parts"`
	Span  lexer.Span `json:"span"`
}

func (e *InterpStringExpr) exprNode()           {}
func (e *InterpStringExpr) GetSpan() lexer.Span { return e.Span }

type IdentExpr struct {
	Name string     `json:"name"`
	Span lexer.Span `json:"span"`
}

func (e *IdentExpr) exprNode()           {}
func (e *IdentExpr) GetSpan() lexer.Span { return e.Span }

type ListExpr struct {
	Items []Expr     `json:"items"`
	Span  lexer.Span `json:"span"`
}

func (e *ListExpr) exprNode()           {}
func (e *ListExpr) GetSpan() lexer.Span { return e.Span }

type MapEntry struct {
	Key   Expr `json:"key"`
	Value Expr `json:"value"`
}

type MapExpr struct {
	Entries []MapEntry `json:"entries"`
	Span    lexer.Span `json:"span"`
}

func (e *MapExpr) exprNode()           {}
func (e *MapExpr) GetSpan() lexer.Span { return e.Span }

type LambdaExpr struct {
	Params []Param    `json:"params,omitempty"`
	Body   []Stmt     `json:"body,omitempty"`
	Span   lexer.Span `json:"span"`
}

func (e *LambdaExpr) exprNode()           {}
func (e *LambdaExpr) GetSpan() lexer.Span { return e.Span }

type StructFieldInit struct {
	Name  string `json:"name"`
	Value Expr   `json:"value"`
}

type StructExpr struct {
	TypeName string            `json:"type_name"`
	Fields   []StructFieldInit `json:"fields"`
	Span     lexer.Span        `json:"span"`
}

func (e *StructExpr) exprNode()           {}
func (e *StructExpr) GetSpan() lexer.Span { return e.Span }

type UnaryExpr struct {
	Op   string     `json:"op"`
	Expr Expr       `json:"expr"`
	Span lexer.Span `json:"span"`
}

func (e *UnaryExpr) exprNode()           {}
func (e *UnaryExpr) GetSpan() lexer.Span { return e.Span }

type BinaryExpr struct {
	Op    string     `json:"op"`
	Left  Expr       `json:"left"`
	Right Expr       `json:"right"`
	Span  lexer.Span `json:"span"`
}

func (e *BinaryExpr) exprNode()           {}
func (e *BinaryExpr) GetSpan() lexer.Span { return e.Span }

type FieldExpr struct {
	Target Expr       `json:"target"`
	Field  string     `json:"field"`
	Span   lexer.Span `json:"span"`
}

func (e *FieldExpr) exprNode()           {}
func (e *FieldExpr) GetSpan() lexer.Span { return e.Span }

type IndexExpr struct {
	Target Expr       `json:"target"`
	Index  Expr       `json:"index"`
	Span   lexer.Span `json:"span"`
}

func (e *IndexExpr) exprNode()           {}
func (e *IndexExpr) GetSpan() lexer.Span { return e.Span }

type CallExpr struct {
	Callee Expr       `json:"callee"`
	Args   []Expr     `json:"args"`
	Span   lexer.Span `json:"span"`
}

func (e *CallExpr) exprNode()           {}
func (e *CallExpr) GetSpan() lexer.Span { return e.Span }

type VerifyExpr struct {
	Target Expr       `json:"target"`
	Span   lexer.Span `json:"span"`
}

func (e *VerifyExpr) exprNode()           {}
func (e *VerifyExpr) GetSpan() lexer.Span { return e.Span }

type TryExpr struct {
	Target Expr       `json:"target"`
	Span   lexer.Span `json:"span"`
}

func (e *TryExpr) exprNode()           {}
func (e *TryExpr) GetSpan() lexer.Span { return e.Span }

type IfExpr struct {
	Cond Expr       `json:"cond"`
	Then []Stmt     `json:"then"`
	Else []Stmt     `json:"else,omitempty"`
	Span lexer.Span `json:"span"`
}

func (e *IfExpr) exprNode()           {}
func (e *IfExpr) GetSpan() lexer.Span { return e.Span }

type MatchArm struct {
	EnumName string     `json:"enum_name,omitempty"`
	Pattern  string     `json:"pattern"`
	LitKind  string     `json:"lit_kind,omitempty"`
	Bind     string     `json:"bind,omitempty"`
	Binds    []string   `json:"binds,omitempty"`
	Guard    Expr       `json:"guard,omitempty"`
	Body     Expr       `json:"body,omitempty"`
	Stmts    []Stmt     `json:"stmts,omitempty"`
	Span     lexer.Span `json:"span"`
}

type MatchExpr struct {
	Subject Expr       `json:"subject"`
	Arms    []MatchArm `json:"arms"`
	Span    lexer.Span `json:"span"`
}

func (e *MatchExpr) exprNode()           {}
func (e *MatchExpr) GetSpan() lexer.Span { return e.Span }
