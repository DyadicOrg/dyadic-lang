// Package vm compiles pure dyadic.ir/1 functions and closures into deterministic
// dyadic.bc/1 stack bytecode and executes them with step-bounded VM semantics.
package vm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/DyadicOrg/dyadic-lang/internal/blackbox"
	"github.com/DyadicOrg/dyadic-lang/internal/ir"
)

const BytecodeSchema = "dyadic.bc/1"

type OpCode string

const (
	OpConst       OpCode = "CONST"
	OpLoad        OpCode = "LOAD"
	OpStore       OpCode = "STORE"
	OpPop         OpCode = "POP"
	OpAdd         OpCode = "ADD"
	OpSub         OpCode = "SUB"
	OpMul         OpCode = "MUL"
	OpDiv         OpCode = "DIV"
	OpMod         OpCode = "MOD"
	OpNeg         OpCode = "NEG"
	OpNot         OpCode = "NOT"
	OpEq          OpCode = "EQ"
	OpNeq         OpCode = "NEQ"
	OpLt          OpCode = "LT"
	OpLte         OpCode = "LTE"
	OpGt          OpCode = "GT"
	OpGte         OpCode = "GTE"
	OpJump        OpCode = "JMP"
	OpJumpIfFalse OpCode = "JMP_FALSE"
	OpMakeList    OpCode = "MAKE_LIST"
	OpMakeMap     OpCode = "MAKE_MAP"
	OpMakeStruct  OpCode = "MAKE_STRUCT"
	OpMakeEnum    OpCode = "MAKE_ENUM"
	OpIndex       OpCode = "INDEX"
	OpIndexAssign OpCode = "INDEX_SET"
	OpField       OpCode = "FIELD"
	OpMakeClosure OpCode = "MAKE_CLOSURE"
	OpCall        OpCode = "CALL"
	OpCallValue   OpCode = "CALL_VAL"
	OpMatchEnum   OpCode = "MATCH_ENUM"
	OpTryUnwrap   OpCode = "TRY_UNWRAP"
	OpIterInit    OpCode = "ITER_LEN"
	OpReturn      OpCode = "RET"
	OpHalt        OpCode = "HALT"
)

type Instr struct {
	Op   OpCode `json:"op"`
	ArgA int    `json:"a,omitempty"`
	ArgB int    `json:"b,omitempty"`
	SArg string `json:"s,omitempty"`
}

type Chunk struct {
	Name   string   `json:"name"`
	Params []string `json:"params,omitempty"`
	Locals []string `json:"locals,omitempty"`
	Code   []Instr  `json:"code"`
}

type BytecodeModule struct {
	Schema    string           `json:"schema"`
	Module    string           `json:"module"`
	Constants []any            `json:"constants,omitempty"`
	Chunks    map[string]Chunk `json:"chunks"`
	Enums     []ir.IREnum      `json:"enums,omitempty"`
}

type ClosureVal struct {
	ChunkName string
	Captured  map[string]any
}

type EnumVal struct {
	Enum    string `json:"_enum"`
	Variant string `json:"_variant"`
	Args    []any  `json:"_args,omitempty"`
}

// Compile compiles all pure functions (and anonymous lambdas) in mod to bytecode chunks.
func Compile(mod *ir.IRModule) (*BytecodeModule, error) {
	if mod == nil {
		return nil, errors.New("cannot compile nil IR module to bytecode")
	}
	bm := &BytecodeModule{
		Schema: BytecodeSchema,
		Module: mod.Module,
		Chunks: make(map[string]Chunk),
		Enums:  append([]ir.IREnum(nil), mod.Enums...),
	}
	c := &bcCompiler{
		bm:    bm,
		enums: make(map[string]ir.IREnum, len(mod.Enums)),
		funcs: make(map[string]bool, len(mod.Functions)),
	}
	for _, e := range mod.Enums {
		c.enums[e.Name] = e
	}
	if _, ok := c.enums["Option"]; !ok {
		c.enums["Option"] = ir.IREnum{
			Name: "Option",
			Variants: []ir.IREnumVariant{
				{Name: "None"},
				{Name: "Some", Fields: []string{"T"}},
			},
		}
	}
	if _, ok := c.enums["Result"]; !ok {
		c.enums["Result"] = ir.IREnum{
			Name: "Result",
			Variants: []ir.IREnumVariant{
				{Name: "Ok", Fields: []string{"T"}},
				{Name: "Err", Fields: []string{"E"}},
			},
		}
	}
	for _, fn := range mod.Functions {
		if !fn.Effectful {
			c.funcs[fn.Name] = true
		}
	}
	for _, fn := range mod.Functions {
		if fn.Effectful {
			continue
		}
		params := make([]string, len(fn.Params))
		for i, p := range fn.Params {
			params[i] = p.Name
		}
		ch, err := c.compileBlockChunk(fn.Name, params, fn.Body)
		if err != nil {
			return nil, fmt.Errorf("bytecode compile %s: %w", fn.Name, err)
		}
		bm.Chunks[fn.Name] = ch
	}
	return bm, nil
}

type bcCompiler struct {
	bm       *bcCompilerModuleAlias
	enums    map[string]ir.IREnum
	funcs    map[string]bool
	lambdaID int
}

type bcCompilerModuleAlias = BytecodeModule

type vmLoopPatch struct {
	breakJumps    []int
	continueJumps []int
}

type chunkBuilder struct {
	parent  *bcCompiler
	chunk   Chunk
	slotMap map[string]int
	loops   []vmLoopPatch
}

func (c *bcCompiler) addConst(v any) int {
	c.bm.Constants = append(c.bm.Constants, v)
	return len(c.bm.Constants) - 1
}

func (c *bcCompiler) compileBlockChunk(name string, params []string, stmts []ir.IRStmt) (Chunk, error) {
	b := &chunkBuilder{
		parent:  c,
		chunk:   Chunk{Name: name, Params: params},
		slotMap: make(map[string]int),
	}
	for _, p := range params {
		b.allocSlot(p)
	}
	if len(stmts) == 0 {
		nilIdx := c.addConst(nil)
		b.emit(Instr{Op: OpConst, ArgA: nilIdx})
		b.emit(Instr{Op: OpReturn})
		return b.chunk, nil
	}
	for i, st := range stmts {
		keepLast := i == len(stmts)-1
		if err := b.compileStmt(st, keepLast); err != nil {
			return Chunk{}, err
		}
	}
	if len(b.chunk.Code) == 0 || b.chunk.Code[len(b.chunk.Code)-1].Op != OpReturn {
		b.emit(Instr{Op: OpReturn})
	}
	return b.chunk, nil
}

func (b *chunkBuilder) allocSlot(name string) int {
	if idx, ok := b.slotMap[name]; ok {
		return idx
	}
	idx := len(b.chunk.Locals)
	b.chunk.Locals = append(b.chunk.Locals, name)
	b.slotMap[name] = idx
	return idx
}

func (b *chunkBuilder) emit(ins Instr) int {
	b.chunk.Code = append(b.chunk.Code, ins)
	return len(b.chunk.Code) - 1
}

func (b *chunkBuilder) compileStmt(st ir.IRStmt, keepValue bool) error {
	switch st.Kind {
	case "let", "assign":
		if st.Expr != nil {
			if err := b.compileExpr(*st.Expr); err != nil {
				return err
			}
		} else {
			b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(nil)})
		}
		slot := b.allocSlot(st.Name)
		b.emit(Instr{Op: OpStore, ArgA: slot, SArg: st.Name})
		if keepValue {
			b.emit(Instr{Op: OpLoad, ArgA: slot, SArg: st.Name})
		}
		return nil

	case "return":
		if st.Expr != nil {
			if err := b.compileExpr(*st.Expr); err != nil {
				return err
			}
		} else {
			b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(nil)})
		}
		b.emit(Instr{Op: OpReturn})
		return nil

	case "expr":
		if st.Expr != nil {
			if err := b.compileExpr(*st.Expr); err != nil {
				return err
			}
			if !keepValue {
				b.emit(Instr{Op: OpPop})
			}
		} else if keepValue {
			b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(nil)})
		}
		return nil

	case "for":
		if err := b.compileExpr(*st.Expr); err != nil {
			return err
		}
		listSlot := b.allocSlot(fmt.Sprintf("__iter_%d", len(b.chunk.Code)))
		b.emit(Instr{Op: OpStore, ArgA: listSlot})
		idxSlot := b.allocSlot(fmt.Sprintf("__idx_%d", len(b.chunk.Code)))
		zeroIdx := b.parent.addConst(int64(0))
		oneIdx := b.parent.addConst(int64(1))
		b.emit(Instr{Op: OpConst, ArgA: zeroIdx})
		b.emit(Instr{Op: OpStore, ArgA: idxSlot})

		loopStart := len(b.chunk.Code)
		b.emit(Instr{Op: OpLoad, ArgA: idxSlot})
		b.emit(Instr{Op: OpLoad, ArgA: listSlot})
		b.emit(Instr{Op: OpIterInit})
		b.emit(Instr{Op: OpLt})
		jmpEnd := b.emit(Instr{Op: OpJumpIfFalse})

		if st.IndexName != "" {
			b.emit(Instr{Op: OpLoad, ArgA: idxSlot})
			b.emit(Instr{Op: OpStore, ArgA: b.allocSlot(st.IndexName), SArg: st.IndexName})
		}
		b.emit(Instr{Op: OpLoad, ArgA: listSlot})
		b.emit(Instr{Op: OpLoad, ArgA: idxSlot})
		b.emit(Instr{Op: OpIndex})
		b.emit(Instr{Op: OpStore, ArgA: b.allocSlot(st.Name), SArg: st.Name})

		b.loops = append(b.loops, vmLoopPatch{})
		for _, bst := range st.Body {
			if err := b.compileStmt(bst, false); err != nil {
				return err
			}
		}
		lp := b.loops[len(b.loops)-1]
		b.loops = b.loops[:len(b.loops)-1]

		incrPos := len(b.chunk.Code)
		for _, cj := range lp.continueJumps {
			b.chunk.Code[cj].ArgA = incrPos
		}
		b.emit(Instr{Op: OpLoad, ArgA: idxSlot})
		b.emit(Instr{Op: OpConst, ArgA: oneIdx})
		b.emit(Instr{Op: OpAdd})
		b.emit(Instr{Op: OpStore, ArgA: idxSlot})
		b.emit(Instr{Op: OpJump, ArgA: loopStart})

		endPos := len(b.chunk.Code)
		b.chunk.Code[jmpEnd].ArgA = endPos
		for _, bj := range lp.breakJumps {
			b.chunk.Code[bj].ArgA = endPos
		}
		if keepValue {
			b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(nil)})
		}
		return nil

	case "while":
		loopStart := len(b.chunk.Code)
		if err := b.compileExpr(*st.Expr); err != nil {
			return err
		}
		jmpEnd := b.emit(Instr{Op: OpJumpIfFalse})
		b.loops = append(b.loops, vmLoopPatch{})
		for _, bst := range st.Body {
			if err := b.compileStmt(bst, false); err != nil {
				return err
			}
		}
		lp := b.loops[len(b.loops)-1]
		b.loops = b.loops[:len(b.loops)-1]
		for _, cj := range lp.continueJumps {
			b.chunk.Code[cj].ArgA = loopStart
		}
		b.emit(Instr{Op: OpJump, ArgA: loopStart})
		endPos := len(b.chunk.Code)
		b.chunk.Code[jmpEnd].ArgA = endPos
		for _, bj := range lp.breakJumps {
			b.chunk.Code[bj].ArgA = endPos
		}
		if keepValue {
			b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(nil)})
		}
		return nil

	case "break":
		if len(b.loops) == 0 {
			return errors.New("break outside of loop in VM compiler")
		}
		j := b.emit(Instr{Op: OpJump})
		b.loops[len(b.loops)-1].breakJumps = append(b.loops[len(b.loops)-1].breakJumps, j)
		return nil

	case "continue":
		if len(b.loops) == 0 {
			return errors.New("continue outside of loop in VM compiler")
		}
		j := b.emit(Instr{Op: OpJump})
		b.loops[len(b.loops)-1].continueJumps = append(b.loops[len(b.loops)-1].continueJumps, j)
		return nil

	case "index_assign":
		if len(st.Args) < 3 {
			return errors.New("index_assign expects (target, index, value)")
		}
		for _, a := range st.Args[:3] {
			if err := b.compileExpr(a); err != nil {
				return err
			}
		}
		b.emit(Instr{Op: OpIndexAssign})
		if keepValue {
			b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(nil)})
		}
		return nil

	case "field_assign":
		if len(st.Args) < 2 {
			return errors.New("field_assign expects (target, value)")
		}
		if err := b.compileExpr(st.Args[0]); err != nil {
			return err
		}
		b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(st.IndexName)})
		if err := b.compileExpr(st.Args[1]); err != nil {
			return err
		}
		b.emit(Instr{Op: OpIndexAssign})
		if keepValue {
			b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(nil)})
		}
		return nil

	default:
		if keepValue {
			b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(nil)})
		}
		return nil
	}
}

func (b *chunkBuilder) compileExpr(expr ir.IRExpr) error {
	switch expr.Kind {
	case "lit":
		b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(expr.Value)})
		return nil
	case "var":
		if slot, ok := b.slotMap[expr.Name]; ok {
			b.emit(Instr{Op: OpLoad, ArgA: slot, SArg: expr.Name})
			return nil
		}
		if b.parent.funcs[expr.Name] {
			b.emit(Instr{Op: OpMakeClosure, SArg: expr.Name})
			return nil
		}
		b.emit(Instr{Op: OpLoad, ArgA: -1, SArg: expr.Name})
		return nil
	case "enum_unit":
		if dot := strings.LastIndexByte(expr.Name, '.'); dot > 0 {
			b.emit(Instr{Op: OpMakeEnum, ArgA: 0, SArg: expr.Name})
			return nil
		}
		b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(expr.Name)})
		return nil
	case "list":
		for _, a := range expr.Args {
			if err := b.compileExpr(a); err != nil {
				return err
			}
		}
		b.emit(Instr{Op: OpMakeList, ArgA: len(expr.Args)})
		return nil
	case "map":
		for _, ent := range expr.Entries {
			if err := b.compileExpr(ent.Key); err != nil {
				return err
			}
			if err := b.compileExpr(ent.Value); err != nil {
				return err
			}
		}
		b.emit(Instr{Op: OpMakeMap, ArgA: len(expr.Entries)})
		return nil
	case "struct":
		for _, f := range expr.Fields {
			b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(f.Name)})
			if err := b.compileExpr(f.Value); err != nil {
				return err
			}
		}
		b.emit(Instr{Op: OpMakeStruct, ArgA: len(expr.Fields), SArg: expr.Name})
		return nil
	case "lambda":
		b.parent.lambdaID++
		lamName := fmt.Sprintf("__lambda_%d", b.parent.lambdaID)
		params := make([]string, len(expr.Params))
		for i, p := range expr.Params {
			params[i] = p.Name
		}
		ch, err := b.parent.compileBlockChunk(lamName, params, expr.Then)
		if err != nil {
			return err
		}
		b.parent.bm.Chunks[lamName] = ch
		b.emit(Instr{Op: OpMakeClosure, SArg: lamName})
		return nil
	case "unary":
		if err := b.compileExpr(expr.Args[0]); err != nil {
			return err
		}
		switch expr.Name {
		case "!", "not":
			b.emit(Instr{Op: OpNot})
		case "-":
			b.emit(Instr{Op: OpNeg})
		}
		return nil
	case "binary":
		if expr.Name == "&&" || expr.Name == "and" {
			if err := b.compileExpr(expr.Args[0]); err != nil {
				return err
			}
			jmpFalse := b.emit(Instr{Op: OpJumpIfFalse})
			if err := b.compileExpr(expr.Args[1]); err != nil {
				return err
			}
			jmpEnd := b.emit(Instr{Op: OpJump})
			b.chunk.Code[jmpFalse].ArgA = len(b.chunk.Code)
			b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(false)})
			b.chunk.Code[jmpEnd].ArgA = len(b.chunk.Code)
			return nil
		}
		if expr.Name == "||" || expr.Name == "or" {
			if err := b.compileExpr(expr.Args[0]); err != nil {
				return err
			}
			jmpRight := b.emit(Instr{Op: OpJumpIfFalse})
			b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(true)})
			jmpEnd := b.emit(Instr{Op: OpJump})
			b.chunk.Code[jmpRight].ArgA = len(b.chunk.Code)
			if err := b.compileExpr(expr.Args[1]); err != nil {
				return err
			}
			b.chunk.Code[jmpEnd].ArgA = len(b.chunk.Code)
			return nil
		}
		if err := b.compileExpr(expr.Args[0]); err != nil {
			return err
		}
		if err := b.compileExpr(expr.Args[1]); err != nil {
			return err
		}
		opMap := map[string]OpCode{
			"+": OpAdd, "-": OpSub, "*": OpMul, "/": OpDiv, "%": OpMod,
			"==": OpEq, "!=": OpNeq, "<": OpLt, "<=": OpLte, ">": OpGt, ">=": OpGte,
		}
		b.emit(Instr{Op: opMap[expr.Name]})
		return nil
	case "field":
		if err := b.compileExpr(expr.Args[0]); err != nil {
			return err
		}
		b.emit(Instr{Op: OpField, SArg: expr.Name})
		return nil
	case "index":
		if err := b.compileExpr(expr.Args[0]); err != nil {
			return err
		}
		if err := b.compileExpr(expr.Args[1]); err != nil {
			return err
		}
		b.emit(Instr{Op: OpIndex})
		return nil
	case "verify":
		return b.compileExpr(expr.Args[0])
	case "try":
		if err := b.compileExpr(expr.Args[0]); err != nil {
			return err
		}
		b.emit(Instr{Op: OpTryUnwrap})
		return nil
	case "call":
		if expr.Name == "" && expr.Cond != nil {
			if err := b.compileExpr(*expr.Cond); err != nil {
				return err
			}
			for _, a := range expr.Args {
				if err := b.compileExpr(a); err != nil {
					return err
				}
			}
			b.emit(Instr{Op: OpCallValue, ArgA: len(expr.Args)})
			return nil
		}
		if dot := strings.LastIndexByte(expr.Name, '.'); dot > 0 {
			if _, isEnum := b.parent.enums[expr.Name[:dot]]; isEnum {
				for _, a := range expr.Args {
					if err := b.compileExpr(a); err != nil {
						return err
					}
				}
				b.emit(Instr{Op: OpMakeEnum, ArgA: len(expr.Args), SArg: expr.Name})
				return nil
			}
		}
		if slot, isLocalVar := b.slotMap[expr.Name]; isLocalVar {
			b.emit(Instr{Op: OpLoad, ArgA: slot, SArg: expr.Name})
			for _, a := range expr.Args {
				if err := b.compileExpr(a); err != nil {
					return err
				}
			}
			b.emit(Instr{Op: OpCallValue, ArgA: len(expr.Args)})
			return nil
		}
		if !b.parent.funcs[expr.Name] && !isVMBuiltin(expr.Name) {
			b.emit(Instr{Op: OpLoad, ArgA: -1, SArg: expr.Name})
			for _, a := range expr.Args {
				if err := b.compileExpr(a); err != nil {
					return err
				}
			}
			b.emit(Instr{Op: OpCallValue, ArgA: len(expr.Args)})
			return nil
		}
		for _, a := range expr.Args {
			if err := b.compileExpr(a); err != nil {
				return err
			}
		}
		b.emit(Instr{Op: OpCall, ArgA: len(expr.Args), SArg: expr.Name})
		return nil
	case "if":
		if err := b.compileExpr(*expr.Cond); err != nil {
			return err
		}
		jmpElse := b.emit(Instr{Op: OpJumpIfFalse})
		if len(expr.Then) == 0 {
			b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(nil)})
		} else {
			for i, st := range expr.Then {
				if err := b.compileStmt(st, i == len(expr.Then)-1); err != nil {
					return err
				}
			}
		}
		jmpEnd := b.emit(Instr{Op: OpJump})
		b.chunk.Code[jmpElse].ArgA = len(b.chunk.Code)
		if len(expr.Else) == 0 {
			b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(nil)})
		} else {
			for i, st := range expr.Else {
				if err := b.compileStmt(st, i == len(expr.Else)-1); err != nil {
					return err
				}
			}
		}
		b.chunk.Code[jmpEnd].ArgA = len(b.chunk.Code)
		return nil
	case "match":
		if err := b.compileExpr(*expr.Cond); err != nil {
			return err
		}
		subjSlot := b.allocSlot(fmt.Sprintf("__match_%d", len(b.chunk.Code)))
		b.emit(Instr{Op: OpStore, ArgA: subjSlot})
		var endJumps []int

		for _, arm := range expr.Arms {
			var skipJumps []int
			isVarBind := arm.Pattern == "_" || (arm.LitKind == "" && arm.EnumName == "" && len(arm.Binds) == 0 && len(arm.Pattern) > 0 && arm.Pattern[0] >= 'a' && arm.Pattern[0] <= 'z')
			if !isVarBind {
				b.emit(Instr{Op: OpLoad, ArgA: subjSlot})
				patKey := arm.Pattern
				if arm.EnumName != "" {
					patKey = arm.EnumName + "." + arm.Pattern
				}
				if arm.LitKind == "" {
					b.emit(Instr{Op: OpMatchEnum, SArg: patKey})
				} else {
					var litVal any = arm.Pattern
					if arm.LitKind == "int" {
						litVal, _ = strconv.ParseInt(arm.Pattern, 10, 64)
					} else if arm.LitKind == "bool" {
						litVal = (arm.Pattern == "true")
					}
					b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(litVal)})
					b.emit(Instr{Op: OpEq})
				}
				skipJumps = append(skipJumps, b.emit(Instr{Op: OpJumpIfFalse}))
			} else if arm.Pattern != "_" {
				b.emit(Instr{Op: OpLoad, ArgA: subjSlot})
				b.emit(Instr{Op: OpStore, ArgA: b.allocSlot(arm.Pattern), SArg: arm.Pattern})
			}

			binds := arm.Binds
			if len(binds) == 0 && arm.Bind != "" {
				binds = []string{arm.Bind}
			}
			for bi, bname := range binds {
				b.emit(Instr{Op: OpLoad, ArgA: subjSlot})
				b.emit(Instr{Op: OpField, SArg: fmt.Sprintf("_arg_%d", bi)})
				b.emit(Instr{Op: OpStore, ArgA: b.allocSlot(bname), SArg: bname})
			}

			if arm.Guard != nil {
				if err := b.compileExpr(*arm.Guard); err != nil {
					return err
				}
				skipJumps = append(skipJumps, b.emit(Instr{Op: OpJumpIfFalse}))
			}

			if len(arm.Stmts) > 0 {
				for si, st := range arm.Stmts {
					if err := b.compileStmt(st, si == len(arm.Stmts)-1); err != nil {
						return err
					}
				}
			} else {
				if err := b.compileExpr(arm.Body); err != nil {
					return err
				}
			}
			endJumps = append(endJumps, b.emit(Instr{Op: OpJump}))
			skipTarget := len(b.chunk.Code)
			for _, sj := range skipJumps {
				b.chunk.Code[sj].ArgA = skipTarget
			}
		}
		b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(nil)})
		endPos := len(b.chunk.Code)
		for _, j := range endJumps {
			b.chunk.Code[j].ArgA = endPos
		}
		return nil
	default:
		b.emit(Instr{Op: OpConst, ArgA: b.parent.addConst(nil)})
		return nil
	}
}

// Execute runs a compiled bytecode chunk with bounded execution steps and returns its result.
func Execute(bm *BytecodeModule, fnName string, args []any, maxSteps int) (any, error) {
	if bm == nil {
		return nil, errors.New("nil bytecode module")
	}
	if maxSteps <= 0 {
		maxSteps = 200000
	}
	steps := 0
	return runChunk(bm, fnName, args, nil, &steps, maxSteps)
}

func runChunk(bm *BytecodeModule, chunkName string, args []any, captured map[string]any, steps *int, maxSteps int) (any, error) {
	ch, ok := bm.Chunks[chunkName]
	if !ok {
		return nil, fmt.Errorf("bytecode chunk %q not found", chunkName)
	}
	locals := make([]any, len(ch.Locals)+len(ch.Params)+4)
	for i := range ch.Params {
		if i < len(args) {
			locals[i] = args[i]
		}
	}

	var stack []any
	pop := func() any {
		n := len(stack)
		if n == 0 {
			return nil
		}
		v := stack[n-1]
		stack = stack[:n-1]
		return v
	}
	push := func(v any) {
		stack = append(stack, v)
	}

	ip := 0
	for ip < len(ch.Code) {
		*steps++
		if *steps > maxSteps {
			return nil, fmt.Errorf("VM step limit exceeded (%d)", maxSteps)
		}
		ins := ch.Code[ip]
		ip++

		switch ins.Op {
		case OpConst:
			push(bm.Constants[ins.ArgA])
		case OpLoad:
			if ins.ArgA >= 0 && ins.ArgA < len(locals) {
				if ins.SArg != "" && locals[ins.ArgA] == nil && captured != nil {
					if cv, ok := captured[ins.SArg]; ok {
						push(cv)
						break
					}
				}
				push(locals[ins.ArgA])
			} else if captured != nil {
				push(captured[ins.SArg])
			} else {
				push(ins.SArg)
			}
		case OpStore:
			val := pop()
			for len(locals) <= ins.ArgA {
				locals = append(locals, nil)
			}
			locals[ins.ArgA] = val
		case OpPop:
			pop()
		case OpNeg:
			v := pop()
			if iv, ok := asInt64(v); ok {
				push(-iv)
			} else {
				push(-asFloat64(v))
			}
		case OpNot:
			push(!asBool(pop()))
		case OpAdd:
			r, l := pop(), pop()
			if _, ok := l.(string); ok {
				push(asString(l) + asString(r))
			} else if _, ok := r.(string); ok {
				push(asString(l) + asString(r))
			} else if li, lok := asInt64(l); lok {
				if ri, rok := asInt64(r); rok {
					push(li + ri)
				} else {
					push(asFloat64(l) + asFloat64(r))
				}
			} else {
				push(asFloat64(l) + asFloat64(r))
			}
		case OpSub:
			r, l := pop(), pop()
			if li, lok := asInt64(l); lok {
				if ri, rok := asInt64(r); rok {
					push(li - ri)
				} else {
					push(asFloat64(l) - asFloat64(r))
				}
			} else {
				push(asFloat64(l) - asFloat64(r))
			}
		case OpMul:
			r, l := pop(), pop()
			if li, lok := asInt64(l); lok {
				if ri, rok := asInt64(r); rok {
					push(li * ri)
				} else {
					push(asFloat64(l) * asFloat64(r))
				}
			} else {
				push(asFloat64(l) * asFloat64(r))
			}
		case OpDiv:
			r, l := pop(), pop()
			if li, lok := asInt64(l); lok {
				if ri, rok := asInt64(r); rok {
					if ri == 0 {
						return nil, errors.New("VM division by zero")
					}
					push(li / ri)
					continue
				}
			}
			rf := asFloat64(r)
			if rf == 0 {
				return nil, errors.New("VM division by zero")
			}
			push(asFloat64(l) / rf)
		case OpMod:
			r, l := pop(), pop()
			li, _ := asInt64(l)
			ri, _ := asInt64(r)
			if ri == 0 {
				return nil, errors.New("VM modulo by zero")
			}
			push(li % ri)
		case OpEq:
			r, l := pop(), pop()
			lj, _ := blackbox.CanonicalString(l)
			rj, _ := blackbox.CanonicalString(r)
			push(lj == rj)
		case OpNeq:
			r, l := pop(), pop()
			lj, _ := blackbox.CanonicalString(l)
			rj, _ := blackbox.CanonicalString(r)
			push(lj != rj)
		case OpLt:
			r, l := pop(), pop()
			push(compareValues(l, r) < 0)
		case OpLte:
			r, l := pop(), pop()
			push(compareValues(l, r) <= 0)
		case OpGt:
			r, l := pop(), pop()
			push(compareValues(l, r) > 0)
		case OpGte:
			r, l := pop(), pop()
			push(compareValues(l, r) >= 0)
		case OpJump:
			ip = ins.ArgA
		case OpJumpIfFalse:
			if !asBool(pop()) {
				ip = ins.ArgA
			}
		case OpMakeList:
			items := make([]any, ins.ArgA)
			for i := ins.ArgA - 1; i >= 0; i-- {
				items[i] = pop()
			}
			push(items)
		case OpMakeMap:
			m := make(map[string]any, ins.ArgA)
			pairs := make([][2]any, ins.ArgA)
			for i := ins.ArgA - 1; i >= 0; i-- {
				val := pop()
				key := pop()
				pairs[i] = [2]any{key, val}
			}
			for _, p := range pairs {
				m[asString(p[0])] = p[1]
			}
			push(m)
		case OpMakeStruct:
			m := map[string]any{"_type": ins.SArg}
			pairs := make([][2]any, ins.ArgA)
			for i := ins.ArgA - 1; i >= 0; i-- {
				val := pop()
				key := pop()
				pairs[i] = [2]any{key, val}
			}
			for _, p := range pairs {
				m[asString(p[0])] = p[1]
			}
			push(m)
		case OpMakeEnum:
			args := make([]any, ins.ArgA)
			for i := ins.ArgA - 1; i >= 0; i-- {
				args[i] = pop()
			}
			enumName, variant := ins.SArg, ins.SArg
			if dot := strings.IndexByte(ins.SArg, '.'); dot > 0 {
				enumName, variant = ins.SArg[:dot], ins.SArg[dot+1:]
			}
			push(EnumVal{Enum: enumName, Variant: variant, Args: args})
		case OpIndex:
			idx := pop()
			target := pop()
			switch c := target.(type) {
			case []any:
				i, _ := asInt64(idx)
				if int(i) >= 0 && int(i) < len(c) {
					push(c[int(i)])
				} else {
					push(nil)
				}
			case map[string]any:
				push(c[asString(idx)])
			case string:
				i, _ := asInt64(idx)
				r := []rune(c)
				if int(i) >= 0 && int(i) < len(r) {
					push(string(r[int(i)]))
				} else {
					push("")
				}
			default:
				push(nil)
			}
		case OpIndexAssign:
			val := pop()
			idx := pop()
			target := pop()
			switch c := target.(type) {
			case []any:
				i, ok := asInt64(idx)
				if !ok || int(i) < 0 || int(i) >= len(c) {
					return nil, fmt.Errorf("VM list index %v out of bounds (len=%d)", idx, len(c))
				}
				c[int(i)] = val
			case map[string]any:
				c[asString(idx)] = val
			default:
				return nil, fmt.Errorf("VM cannot index-assign %T", target)
			}
		case OpTryUnwrap:
			val := pop()
			ev, ok := val.(EnumVal)
			if !ok {
				return nil, fmt.Errorf("VM ? requires Result or Option enum, got %T", val)
			}
			if (ev.Enum == "Result" && ev.Variant == "Ok") || (ev.Enum == "Option" && ev.Variant == "Some") {
				if len(ev.Args) > 0 {
					push(ev.Args[0])
				} else {
					push(nil)
				}
			} else if (ev.Enum == "Result" && ev.Variant == "Err") || (ev.Enum == "Option" && ev.Variant == "None") {
				return ev, nil
			} else {
				return nil, fmt.Errorf("VM ? unexpected variant %s.%s", ev.Enum, ev.Variant)
			}
		case OpField:
			target := pop()
			if ev, ok := target.(EnumVal); ok && strings.HasPrefix(ins.SArg, "_arg_") {
				ai, _ := strconv.Atoi(strings.TrimPrefix(ins.SArg, "_arg_"))
				if ai >= 0 && ai < len(ev.Args) {
					push(ev.Args[ai])
				} else {
					push(nil)
				}
			} else if m, ok := target.(map[string]any); ok {
				push(m[ins.SArg])
			} else {
				push(nil)
			}
		case OpMatchEnum:
			subj := pop()
			if ev, ok := subj.(EnumVal); ok {
				if dot := strings.LastIndexByte(ins.SArg, '.'); dot > 0 {
					push(ev.Enum == ins.SArg[:dot] && ev.Variant == ins.SArg[dot+1:])
				} else {
					push(ev.Variant == ins.SArg)
				}
			} else {
				push(asString(subj) == ins.SArg)
			}
		case OpIterInit:
			target := pop()
			if arr, ok := target.([]any); ok {
				push(int64(len(arr)))
			} else {
				push(int64(0))
			}
		case OpMakeClosure:
			snap := make(map[string]any, len(captured)+len(ch.Locals))
			for k, v := range captured {
				snap[k] = v
			}
			for idx, name := range ch.Locals {
				if name != "" && idx < len(locals) {
					snap[name] = locals[idx]
				}
			}
			push(ClosureVal{ChunkName: ins.SArg, Captured: snap})
		case OpCallValue:
			cargs := make([]any, ins.ArgA)
			for i := ins.ArgA - 1; i >= 0; i-- {
				cargs[i] = pop()
			}
			fnVal := pop()
			cl, ok := fnVal.(ClosureVal)
			if !ok {
				return nil, fmt.Errorf("cannot call non-function value %T", fnVal)
			}
			res, err := runChunk(bm, cl.ChunkName, cargs, cl.Captured, steps, maxSteps)
			if err != nil {
				return nil, err
			}
			push(res)
		case OpCall:
			cargs := make([]any, ins.ArgA)
			for i := ins.ArgA - 1; i >= 0; i-- {
				cargs[i] = pop()
			}
			res, err := callVMBuiltinOrChunk(bm, ins.SArg, cargs, steps, maxSteps)
			if err != nil {
				return nil, err
			}
			push(res)
		case OpReturn:
			return pop(), nil
		case OpHalt:
			return nil, nil
		}
	}
	return pop(), nil
}

func isVMBuiltin(name string) bool {
	switch name {
	case "len", "str_len", "str", "to_str", "int", "float",
		"contains", "contains_str", "sha256", "range",
		"map", "filter", "fold", "sum", "join", "trim", "replace",
		"lower", "upper", "starts_with", "ends_with", "push", "slice",
		"keys", "has_key", "split", "values", "merge", "concat",
		"reverse", "sort", "min", "max", "unique",
		"json_encode", "json_encode_value", "json_decode",
		"any", "all", "assert", "assert_eq":
		return true
	default:
		return false
	}
}

func callVMBuiltinOrChunk(bm *BytecodeModule, name string, args []any, steps *int, maxSteps int) (any, error) {
	switch name {
	case "len", "str_len":
		if len(args) == 0 {
			return int64(0), nil
		}
		switch v := args[0].(type) {
		case string:
			return int64(len(v)), nil
		case []any:
			return int64(len(v)), nil
		case map[string]any:
			return int64(len(v)), nil
		}
		return int64(0), nil
	case "str", "to_str":
		if len(args) == 0 {
			return "", nil
		}
		return asString(args[0]), nil
	case "int":
		if iv, ok := asInt64(args[0]); ok {
			return iv, nil
		}
		iv, _ := strconv.ParseInt(asString(args[0]), 10, 64)
		return iv, nil
	case "contains", "contains_str":
		if len(args) < 2 {
			return false, nil
		}
		if arr, ok := args[0].([]any); ok {
			needleCanon, _ := blackbox.CanonicalString(args[1])
			for _, x := range arr {
				xCanon, _ := blackbox.CanonicalString(x)
				if xCanon == needleCanon {
					return true, nil
				}
			}
			return false, nil
		}
		if mp, ok := args[0].(map[string]any); ok {
			_, exists := mp[asString(args[1])]
			return exists, nil
		}
		return strings.Contains(asString(args[0]), asString(args[1])), nil
	case "sha256":
		if len(args) == 0 {
			return "", nil
		}
		sum := sha256.Sum256([]byte(asString(args[0])))
		return hex.EncodeToString(sum[:]), nil
	case "range":
		if len(args) == 0 {
			return []any{}, nil
		}
		var lo, hi int64
		if len(args) == 1 {
			hi, _ = asInt64(args[0])
		} else {
			lo, _ = asInt64(args[0])
			hi, _ = asInt64(args[1])
		}
		var out []any
		for i := lo; i < hi; i++ {
			out = append(out, i)
		}
		return out, nil
	case "map":
		cl, ok := args[1].(ClosureVal)
		if !ok {
			return nil, errors.New("map expects closure")
		}
		items, _ := args[0].([]any)
		out := make([]any, len(items))
		for i, x := range items {
			v, err := runChunk(bm, cl.ChunkName, []any{x}, cl.Captured, steps, maxSteps)
			if err != nil {
				return nil, err
			}
			out[i] = v
		}
		return out, nil
	case "filter":
		cl, ok := args[1].(ClosureVal)
		if !ok {
			return nil, errors.New("filter expects closure")
		}
		items, _ := args[0].([]any)
		var out []any
		for _, x := range items {
			v, err := runChunk(bm, cl.ChunkName, []any{x}, cl.Captured, steps, maxSteps)
			if err != nil {
				return nil, err
			}
			if asBool(v) {
				out = append(out, x)
			}
		}
		return out, nil
	case "fold":
		cl, ok := args[2].(ClosureVal)
		if !ok {
			return nil, errors.New("fold expects closure")
		}
		acc := args[1]
		items, _ := args[0].([]any)
		for _, x := range items {
			var err error
			acc, err = runChunk(bm, cl.ChunkName, []any{acc, x}, cl.Captured, steps, maxSteps)
			if err != nil {
				return nil, err
			}
		}
		return acc, nil
	case "sum":
		var tot int64
		if arr, ok := args[0].([]any); ok {
			for _, x := range arr {
				if iv, ok := asInt64(x); ok {
					tot += iv
				}
			}
		}
		return tot, nil
	case "join":
		sep := asString(args[1])
		arr, _ := args[0].([]any)
		parts := make([]string, len(arr))
		for i, x := range arr {
			parts[i] = asString(x)
		}
		return strings.Join(parts, sep), nil
	case "trim":
		if len(args) == 0 {
			return "", nil
		}
		return strings.TrimSpace(asString(args[0])), nil
	case "replace":
		if len(args) < 3 {
			return asString(args[0]), nil
		}
		return strings.ReplaceAll(asString(args[0]), asString(args[1]), asString(args[2])), nil
	case "lower":
		return strings.ToLower(asString(args[0])), nil
	case "upper":
		return strings.ToUpper(asString(args[0])), nil
	case "starts_with":
		return len(args) >= 2 && strings.HasPrefix(asString(args[0]), asString(args[1])), nil
	case "ends_with":
		return len(args) >= 2 && strings.HasSuffix(asString(args[0]), asString(args[1])), nil
	case "push":
		var base []any
		if len(args) > 0 {
			if arr, ok := args[0].([]any); ok {
				base = append([]any(nil), arr...)
			}
		}
		if len(args) > 1 {
			base = append(base, args[1])
		}
		return base, nil
	case "slice":
		sIdx, _ := asInt64(args[1])
		eIdx, _ := asInt64(args[2])
		if s, ok := args[0].(string); ok {
			isASCII := true
			for bi := 0; bi < len(s); bi++ {
				if s[bi] >= 0x80 {
					isASCII = false
					break
				}
			}
			lo, hi := int(sIdx), int(eIdx)
			if isASCII {
				if lo < 0 {
					lo = 0
				}
				if hi > len(s) {
					hi = len(s)
				}
				if lo > hi {
					return "", nil
				}
				return s[lo:hi], nil
			}
			r := []rune(s)
			if lo < 0 {
				lo = 0
			}
			if hi > len(r) {
				hi = len(r)
			}
			if lo > hi {
				return "", nil
			}
			return string(r[lo:hi]), nil
		}
		items, _ := args[0].([]any)
		lo, hi := int(sIdx), int(eIdx)
		if lo < 0 {
			lo = 0
		}
		if hi > len(items) {
			hi = len(items)
		}
		if lo > hi {
			return []any{}, nil
		}
		return append([]any(nil), items[lo:hi]...), nil
	case "keys":
		if m, ok := args[0].(map[string]any); ok {
			ks := make([]string, 0, len(m))
			for k := range m {
				ks = append(ks, k)
			}
			sort.Strings(ks)
			out := make([]any, len(ks))
			for i, k := range ks {
				out[i] = k
			}
			return out, nil
		}
		return []any{}, nil
	case "has_key":
		if m, ok := args[0].(map[string]any); ok && len(args) > 1 {
			_, exists := m[asString(args[1])]
			return exists, nil
		}
		return false, nil
	case "float":
		if len(args) == 0 {
			return float64(0), nil
		}
		return asFloat64(args[0]), nil
	case "split":
		if len(args) < 2 {
			return []any{}, nil
		}
		parts := strings.Split(asString(args[0]), asString(args[1]))
		out := make([]any, len(parts))
		for i, p := range parts {
			out[i] = p
		}
		return out, nil
	case "values":
		if len(args) == 0 {
			return []any{}, nil
		}
		if m, ok := args[0].(map[string]any); ok {
			ks := make([]string, 0, len(m))
			for k := range m {
				ks = append(ks, k)
			}
			sort.Strings(ks)
			out := make([]any, len(ks))
			for i, k := range ks {
				out[i] = m[k]
			}
			return out, nil
		}
		return []any{}, nil
	case "merge":
		out := map[string]any{}
		for _, arg := range args {
			if m, ok := arg.(map[string]any); ok {
				for k, v := range m {
					out[k] = v
				}
			}
		}
		return out, nil
	case "concat":
		if len(args) > 0 {
			if _, isStr := args[0].(string); isStr {
				var sb strings.Builder
				for _, arg := range args {
					sb.WriteString(asString(arg))
				}
				return sb.String(), nil
			}
		}
		var out []any
		for _, arg := range args {
			if arr, ok := arg.([]any); ok {
				out = append(out, arr...)
			}
		}
		if out == nil {
			return []any{}, nil
		}
		return out, nil
	case "reverse":
		if len(args) == 0 {
			return []any{}, nil
		}
		if arr, ok := args[0].([]any); ok {
			out := make([]any, len(arr))
			for i := range arr {
				out[i] = arr[len(arr)-1-i]
			}
			return out, nil
		}
		return []any{}, nil
	case "sort":
		if len(args) == 0 {
			return []any{}, nil
		}
		arr, _ := args[0].([]any)
		out := append([]any(nil), arr...)
		sort.Slice(out, func(i, j int) bool {
			return asString(out[i]) < asString(out[j])
		})
		return out, nil
	case "min":
		if len(args) == 0 {
			return nil, errors.New("min expects non-empty list")
		}
		arr, _ := args[0].([]any)
		if len(arr) == 0 {
			return nil, errors.New("min expects non-empty list")
		}
		best := arr[0]
		for _, x := range arr[1:] {
			if compareValues(x, best) < 0 {
				best = x
			}
		}
		return best, nil
	case "max":
		if len(args) == 0 {
			return nil, errors.New("max expects non-empty list")
		}
		arr, _ := args[0].([]any)
		if len(arr) == 0 {
			return nil, errors.New("max expects non-empty list")
		}
		best := arr[0]
		for _, x := range arr[1:] {
			if compareValues(x, best) > 0 {
				best = x
			}
		}
		return best, nil
	case "unique":
		if len(args) == 0 {
			return []any{}, nil
		}
		arr, _ := args[0].([]any)
		seen := make(map[string]bool, len(arr))
		out := make([]any, 0, len(arr))
		for _, x := range arr {
			k, err := blackbox.CanonicalString(x)
			if err != nil {
				k = asString(x)
			}
			if !seen[k] {
				seen[k] = true
				out = append(out, x)
			}
		}
		return out, nil
	case "json_encode", "json_encode_value":
		if len(args) == 0 {
			return "null", nil
		}
		raw, err := json.Marshal(args[0])
		if err != nil {
			return nil, err
		}
		return string(raw), nil
	case "json_decode":
		if len(args) == 0 {
			return nil, nil
		}
		var out any
		dec := json.NewDecoder(strings.NewReader(asString(args[0])))
		dec.UseNumber()
		if err := dec.Decode(&out); err != nil {
			return nil, err
		}
		return out, nil
	case "any":
		if len(args) < 2 {
			return nil, errors.New("any expects (list, fn)")
		}
		cl, ok := args[1].(ClosureVal)
		if !ok {
			return nil, errors.New("any expects closure")
		}
		items, _ := args[0].([]any)
		for _, x := range items {
			v, err := runChunk(bm, cl.ChunkName, []any{x}, cl.Captured, steps, maxSteps)
			if err != nil {
				return nil, err
			}
			if asBool(v) {
				return true, nil
			}
		}
		return false, nil
	case "all":
		if len(args) < 2 {
			return nil, errors.New("all expects (list, fn)")
		}
		cl, ok := args[1].(ClosureVal)
		if !ok {
			return nil, errors.New("all expects closure")
		}
		items, _ := args[0].([]any)
		for _, x := range items {
			v, err := runChunk(bm, cl.ChunkName, []any{x}, cl.Captured, steps, maxSteps)
			if err != nil {
				return nil, err
			}
			if !asBool(v) {
				return false, nil
			}
		}
		return true, nil
	case "assert":
		if len(args) == 0 || !asBool(args[0]) {
			return nil, errors.New("assertion failed")
		}
		return nil, nil
	case "assert_eq":
		if len(args) < 2 {
			return nil, errors.New("assert_eq expects 2 arguments")
		}
		lj, _ := blackbox.CanonicalString(args[0])
		rj, _ := blackbox.CanonicalString(args[1])
		if lj != rj {
			return nil, fmt.Errorf("assertion failed: got %s, want %s", lj, rj)
		}
		return nil, nil
	}
	if _, ok := bm.Chunks[name]; !ok {
		if dot := strings.LastIndexByte(name, '.'); dot > 0 {
			shortName := name[dot+1:]
			if _, ok2 := bm.Chunks[shortName]; ok2 {
				name = shortName
			}
		}
	}
	return runChunk(bm, name, args, nil, steps, maxSteps)
}

// ReadDYBC loads a serialized .dybc bytecode container while restoring exact integer constants.
func ReadDYBC(path string) (*BytecodeModule, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var bm BytecodeModule
	if err := dec.Decode(&bm); err != nil {
		return nil, fmt.Errorf("decode %s: %w", path, err)
	}
	for i, c := range bm.Constants {
		if num, ok := c.(json.Number); ok {
			if iv, err := num.Int64(); err == nil {
				bm.Constants[i] = iv
			} else if fv, err := num.Float64(); err == nil {
				bm.Constants[i] = fv
			} else {
				bm.Constants[i] = num.String()
			}
		}
	}
	return &bm, nil
}

func compareValues(l, r any) int {
	if ls, lok := l.(string); lok {
		if rs, rok := r.(string); rok {
			return strings.Compare(ls, rs)
		}
	}
	if li, lok := asInt64(l); lok {
		if ri, rok := asInt64(r); rok {
			switch {
			case li < ri:
				return -1
			case li > ri:
				return 1
			default:
				return 0
			}
		}
	}
	lf, rf := asFloat64(l), asFloat64(r)
	switch {
	case lf < rf:
		return -1
	case lf > rf:
		return 1
	default:
		return 0
	}
}

// Disassemble renders a readable instruction listing for every compiled chunk.
func Disassemble(bm *BytecodeModule) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("; module %s (%s)\n", bm.Module, bm.Schema))
	names := make([]string, 0, len(bm.Chunks))
	for k := range bm.Chunks {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		ch := bm.Chunks[name]
		b.WriteString(fmt.Sprintf("\nfn %s(%s):\n", name, strings.Join(ch.Params, ", ")))
		for i, ins := range ch.Code {
			b.WriteString(fmt.Sprintf("  %04d  %-10s", i, ins.Op))
			if ins.ArgA != 0 || ins.Op == OpConst || ins.Op == OpLoad || ins.Op == OpStore || ins.Op == OpJump || ins.Op == OpJumpIfFalse || ins.Op == OpCall || ins.Op == OpMakeList {
				b.WriteString(fmt.Sprintf(" a=%d", ins.ArgA))
			}
			if ins.SArg != "" {
				b.WriteString(fmt.Sprintf(" (%s)", ins.SArg))
			}
			if ins.Op == OpConst && ins.ArgA >= 0 && ins.ArgA < len(bm.Constants) {
				b.WriteString(fmt.Sprintf(" ; %v", bm.Constants[ins.ArgA]))
			}
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func asInt64(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case float64:
		if math.Trunc(x) == x {
			return int64(x), true
		}
		return 0, false
	case json.Number:
		iv, err := x.Int64()
		return iv, err == nil
	default:
		return 0, false
	}
}

func asFloat64(v any) float64 {
	switch x := v.(type) {
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0
		}
		return x
	case json.Number:
		f, _ := x.Float64()
		return f
	default:
		return 0
	}
}

func asBool(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case int64:
		return x != 0
	case int:
		return x != 0
	case float64:
		return x != 0
	case string:
		return x != ""
	default:
		return true
	}
}

func asString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case int:
		return strconv.Itoa(x)
	case float64:
		return strconv.FormatFloat(x, 'g', -1, 64)
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	case EnumVal:
		if len(x.Args) == 0 {
			return x.Enum + "." + x.Variant
		}
		parts := make([]string, len(x.Args))
		for i, a := range x.Args {
			parts[i] = asString(a)
		}
		return fmt.Sprintf("%s.%s(%s)", x.Enum, x.Variant, strings.Join(parts, ", "))
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}
