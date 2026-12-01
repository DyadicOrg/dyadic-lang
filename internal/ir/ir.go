// Package ir defines dyadic.ir/1 core graph structures, canonical content hashing,
// topological validation, and .dyc artifact serialization.
package ir

import (
	"bytes"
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
	EnumName string   `json:"enum_name,omitempty"`
	Pattern  string   `json:"pattern"`
	LitKind  string   `json:"lit_kind,omitempty"`
	Bind     string   `json:"bind,omitempty"`
	Binds    []string `json:"binds,omitempty"`
	Guard    *IRExpr  `json:"guard,omitempty"`
	Body     IRExpr   `json:"body,omitempty"`
	Stmts    []IRStmt `json:"stmts,omitempty"`
}

type IRMapEntry struct {
	Key   IRExpr `json:"key"`
	Value IRExpr `json:"value"`
}

type IREnumVariant struct {
	Name   string   `json:"name"`
	Fields []string `json:"fields,omitempty"`
}

type IREnum struct {
	Name       string          `json:"name"`
	TypeParams []string        `json:"type_params,omitempty"`
	Variants   []IREnumVariant `json:"variants"`
}

type IRTypeField struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type IRType struct {
	Name       string        `json:"name"`
	TypeParams []string      `json:"type_params,omitempty"`
	Alias      string        `json:"alias,omitempty"`
	Fields     []IRTypeField `json:"fields,omitempty"`
}

type IRTest struct {
	Name string     `json:"name"`
	Body []IRStmt   `json:"body,omitempty"`
	Span lexer.Span `json:"span"`
}

type IRExpr struct {
	Kind    string        `json:"kind"` // lit | var | future | list | map | struct | lambda | enum_unit | unary | binary | field | index | call | verify | try | if | match
	LitKind string        `json:"lit_kind,omitempty"`
	Value   any           `json:"value,omitempty"`
	Name    string        `json:"name,omitempty"`
	Future  *FutureRef    `json:"future,omitempty"`
	Args    []IRExpr      `json:"args,omitempty"`
	Params  []IRParam     `json:"params,omitempty"`
	Entries []IRMapEntry  `json:"entries,omitempty"`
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
	Kind      string   `json:"kind"` // let | assign | index_assign | for | while | break | continue | return | expr | require_approval
	Name      string   `json:"name,omitempty"`
	IndexName string   `json:"index_name,omitempty"`
	Args      []IRExpr `json:"args,omitempty"`
	Expr      *IRExpr  `json:"expr,omitempty"`
	Body      []IRStmt `json:"body,omitempty"`
	Reason    string   `json:"reason,omitempty"`
	Target    string   `json:"target,omitempty"`
	Mod       *IRMod   `json:"mod,omitempty"`
}

type IRParam struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type IRCap struct {
	Name     string   `json:"name"`
	Effect   string   `json:"effect"`
	Risk     string   `json:"risk"`
	Hosts    []string `json:"hosts,omitempty"`
	Paths    []string `json:"paths,omitempty"`
	Commands []string `json:"commands,omitempty"`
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
	Module       string    `json:"module,omitempty"`
	TypeParams   []string  `json:"type_params,omitempty"`
	Pub          bool      `json:"pub,omitempty"`
	Effectful    bool      `json:"effectful,omitempty"`
	Speculatable bool      `json:"speculatable,omitempty"`
	Params       []IRParam `json:"params,omitempty"`
	ReturnType   string    `json:"return_type"`
	Caps         []string  `json:"caps,omitempty"`
	Body         []IRStmt  `json:"body,omitempty"`
}

type IRNode struct {
	ID            string            `json:"id"`
	Bind          string            `json:"bind,omitempty"`
	ContentHash   string            `json:"content_hash"`
	Op            string            `json:"op"` // const | pure_call | effect_call | speculate_read | agent_run | verify_taint | approval_gate | branch | loop | return
	Symbol        string            `json:"symbol,omitempty"`
	Capability    string            `json:"capability,omitempty"`
	Risk          string            `json:"risk,omitempty"`
	Speculatable  bool              `json:"speculatable,omitempty"`
	TaintedOutput bool              `json:"tainted_output,omitempty"`
	Inputs        []IRExpr          `json:"inputs,omitempty"`
	LoopInit      map[string]IRExpr `json:"loop_init,omitempty"`
	LoopOut       []string          `json:"loop_out,omitempty"`
	Body          []IRStmt          `json:"body,omitempty"`
	When          *IRExpr           `json:"when,omitempty"`
	DependsOn     []string          `json:"depends_on,omitempty"`
	Retry         int               `json:"retry,omitempty"`
	BackoffMS     int64             `json:"backoff_ms,omitempty"`
	TimeoutMS     int64             `json:"timeout_ms,omitempty"`
	OnFailure     string            `json:"on_failure,omitempty"`
	Span          lexer.Span        `json:"span"`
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
	Types        []IRType     `json:"types,omitempty"`
	Enums        []IREnum     `json:"enums,omitempty"`
	Functions    []IRFunction `json:"functions,omitempty"`
	Graphs       []IRGraph    `json:"graphs,omitempty"`
	Tests        []IRTest     `json:"tests,omitempty"`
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

// ReadDYC decodes a compiled .dyc artifact container preserving exact integer literal types.
func ReadDYC(path string) (*IRModule, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var mod IRModule
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&mod); err != nil {
		return nil, err
	}
	normalizeModuleLiterals(&mod)
	return &mod, nil
}

func normalizeModuleLiterals(mod *IRModule) {
	for i := range mod.Functions {
		normalizeStmts(mod.Functions[i].Body)
	}
	for i := range mod.Tests {
		normalizeStmts(mod.Tests[i].Body)
	}
	for gi := range mod.Graphs {
		for ni := range mod.Graphs[gi].Nodes {
			n := &mod.Graphs[gi].Nodes[ni]
			for ai := range n.Inputs {
				normalizeExpr(&n.Inputs[ai])
			}
			for k, v := range n.LoopInit {
				normalizeExpr(&v)
				n.LoopInit[k] = v
			}
			normalizeStmts(n.Body)
			if n.When != nil {
				normalizeExpr(n.When)
			}
		}
	}
}

func normalizeStmts(stmts []IRStmt) {
	for i := range stmts {
		st := &stmts[i]
		for ai := range st.Args {
			normalizeExpr(&st.Args[ai])
		}
		if st.Expr != nil {
			normalizeExpr(st.Expr)
		}
		if st.Mod != nil && st.Mod.When != nil {
			normalizeExpr(st.Mod.When)
		}
		normalizeStmts(st.Body)
	}
}

func normalizeExpr(e *IRExpr) {
	if e == nil {
		return
	}
	if e.Kind == "lit" {
		if num, ok := e.Value.(json.Number); ok {
			switch e.LitKind {
			case "int", "duration":
				if iv, err := num.Int64(); err == nil {
					e.Value = iv
				}
			case "float":
				if fv, err := num.Float64(); err == nil {
					e.Value = fv
				}
			}
		}
	}
	for i := range e.Args {
		normalizeExpr(&e.Args[i])
	}
	for i := range e.Entries {
		normalizeExpr(&e.Entries[i].Key)
		normalizeExpr(&e.Entries[i].Value)
	}
	for i := range e.Fields {
		normalizeExpr(&e.Fields[i].Value)
	}
	if e.Cond != nil {
		normalizeExpr(e.Cond)
	}
	normalizeStmts(e.Then)
	normalizeStmts(e.Else)
	for i := range e.Arms {
		if e.Arms[i].Guard != nil {
			normalizeExpr(e.Arms[i].Guard)
		}
		normalizeExpr(&e.Arms[i].Body)
		normalizeStmts(e.Arms[i].Stmts)
	}
}
