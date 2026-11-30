// Package ir defines dyadic.ir/1 core graph structures, canonical content hashing,
// topological validation, and .dyc artifact serialization.
package ir

import (
	"encoding/json"
	"os"

	"github.com/DyadicOrg/dyadic-lang/internal/lexer"
)

const SchemaVersion = "dyadic.ir/1"

type FutureRef struct {
	Node  string `json:"node"`
	Field string `json:"field,omitempty"`
	Index *int   `json:"index,omitempty"`
}

type IRFieldInit struct {
	Name  string `json:"name"`
	Value IRExpr `json:"value"`
}

type IRMatchArm struct {
	Pattern string `json:"pattern"`
	Bind    string `json:"bind,omitempty"`
	Body    IRExpr `json:"body"`
}

type IRExpr struct {
	Kind    string        `json:"kind"` // lit | var | future | list | struct | unary | binary | field | index | call | verify | if | match
	LitKind string        `json:"lit_kind,omitempty"`
	Value   any           `json:"value,omitempty"`
	Name    string        `json:"name,omitempty"`
	Future  *FutureRef    `json:"future,omitempty"`
	Args    []IRExpr      `json:"args,omitempty"`
	Fields  []IRFieldInit `json:"fields,omitempty"`
	Cond    *IRExpr       `json:"cond,omitempty"`
	Then    []IRStmt      `json:"then,omitempty"`
	Else    []IRStmt      `json:"else,omitempty"`
	Arms    []IRMatchArm  `json:"arms,omitempty"`
}

type IRMod struct {
	When      *IRExpr `json:"when,omitempty"`
	Retry     int     `json:"retry,omitempty"`
	BackoffMS int64   `json:"backoff_ms,omitempty"`
	TimeoutMS int64   `json:"timeout_ms,omitempty"`
	OnFailure string  `json:"on_failure,omitempty"`
}

type IRStmt struct {
	Kind   string  `json:"kind"` // let | return | expr | require_approval
	Name   string  `json:"name,omitempty"`
	Expr   *IRExpr `json:"expr,omitempty"`
	Reason string  `json:"reason,omitempty"`
	Target string  `json:"target,omitempty"`
	Mod    *IRMod  `json:"mod,omitempty"`
}

type IRParam struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type IRCap struct {
	Name   string   `json:"name"`
	Effect string   `json:"effect"`
	Risk   string   `json:"risk"`
	Hosts  []string `json:"hosts,omitempty"`
	Paths  []string `json:"paths,omitempty"`
}

type IRRole struct {
	Name     string   `json:"name"`
	Model    string   `json:"model"`
	Fallback []string `json:"fallback,omitempty"`
	FreeOnly bool     `json:"free_only,omitempty"`
}

type IRAgent struct {
	Name         string   `json:"name"`
	Role         string   `json:"role"`
	Caps         []string `json:"caps,omitempty"`
	Instructions string   `json:"instructions,omitempty"`
	Memory       bool     `json:"memory,omitempty"`
}

type IRBudget struct {
	Name        string  `json:"name,omitempty"`
	Calls       int     `json:"calls,omitempty"`
	Nodes       int     `json:"nodes,omitempty"`
	Concurrency int     `json:"concurrency,omitempty"`
	CostUSD     float64 `json:"cost_usd,omitempty"`
	HasCost     bool    `json:"has_cost,omitempty"`
	WallMS      int64   `json:"wall_ms,omitempty"`
}

type IRRule struct {
	Effect string `json:"effect"`
	Target string `json:"target"`
}

type IRFunction struct {
	Name         string    `json:"name"`
	Pub          bool      `json:"pub,omitempty"`
	Effectful    bool      `json:"effectful,omitempty"`
	Speculatable bool      `json:"speculatable,omitempty"`
	Params       []IRParam `json:"params,omitempty"`
	ReturnType   string    `json:"return_type"`
	Caps         []string  `json:"caps,omitempty"`
	Body         []IRStmt  `json:"body,omitempty"`
}

type IRNode struct {
	ID            string     `json:"id"`
	Bind          string     `json:"bind,omitempty"`
	ContentHash   string     `json:"content_hash"`
	Op            string     `json:"op"` // const | pure_call | effect_call | speculate_read | agent_run | verify_taint | approval_gate | branch | return
	Symbol        string     `json:"symbol,omitempty"`
	Capability    string     `json:"capability,omitempty"`
	Risk          string     `json:"risk,omitempty"`
	Speculatable  bool       `json:"speculatable,omitempty"`
	TaintedOutput bool       `json:"tainted_output,omitempty"`
	Inputs        []IRExpr   `json:"inputs,omitempty"`
	When          *IRExpr    `json:"when,omitempty"`
	DependsOn     []string   `json:"depends_on,omitempty"`
	Retry         int        `json:"retry,omitempty"`
	BackoffMS     int64      `json:"backoff_ms,omitempty"`
	TimeoutMS     int64      `json:"timeout_ms,omitempty"`
	OnFailure     string     `json:"on_failure,omitempty"`
	Span          lexer.Span `json:"span"`
}

type IRGraph struct {
	Name         string    `json:"name"`
	Workflow     bool      `json:"workflow"`
	Params       []IRParam `json:"params,omitempty"`
	ReturnType   string    `json:"return_type"`
	Caps         []string  `json:"caps,omitempty"`
	Budget       IRBudget  `json:"budget"`
	Agents       []IRAgent `json:"agents,omitempty"`
	Nodes        []IRNode  `json:"nodes"`
	ResultNode   string    `json:"result_node,omitempty"`
	ReviewSHA256 string    `json:"review_sha256"`
}

type IRModule struct {
	Schema       string       `json:"schema"`
	Module       string       `json:"module"`
	ArtifactKind string       `json:"artifact_kind"` // program | library | workflow
	Entrypoint   string       `json:"entrypoint,omitempty"`
	SystemMode   string       `json:"system_mode"`
	SystemAudit  string       `json:"system_audit"`
	Rules        []IRRule     `json:"rules,omitempty"`
	SourceSHA256 string       `json:"source_sha256"`
	ReviewSHA256 string       `json:"review_sha256"`
	Capabilities []IRCap      `json:"capabilities,omitempty"`
	Roles        []IRRole     `json:"roles,omitempty"`
	Agents       []IRAgent    `json:"agents,omitempty"`
	Budgets      []IRBudget   `json:"budgets,omitempty"`
	Functions    []IRFunction `json:"functions,omitempty"`
	Graphs       []IRGraph    `json:"graphs,omitempty"`
}

// WriteDYC encodes an IRModule deterministically as a .dyc JSON container.
func WriteDYC(path string, mod *IRModule) error {
	raw, err := json.MarshalIndent(mod, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	return os.WriteFile(path, raw, 0o644)
}

// ReadDYC decodes a compiled .dyc artifact container.
func ReadDYC(path string) (*IRModule, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var mod IRModule
	if err := json.Unmarshal(raw, &mod); err != nil {
		return nil, err
	}
	return &mod, nil
}
