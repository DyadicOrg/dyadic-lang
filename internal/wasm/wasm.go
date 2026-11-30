// Package wasm compiles pure deterministic Dyadic numeric and boolean functions
// directly into binary WebAssembly 1.0 (.wasm) modules with zero external toolchain dependencies.
package wasm

import (
	"bytes"
	"errors"
	"fmt"
	"sort"

	"github.com/DyadicOrg/dyadic-lang/internal/ir"
)

type wasmFunc struct {
	IR        ir.IRFunction
	Index     uint32
	TypeIndex uint32
	Locals    []string
	LocalSlot map[string]uint32
}

// Compile compiles eligible pure integer/boolean functions in mod into binary WebAssembly 1.0 bytes.
func Compile(mod *ir.IRModule) ([]byte, []string, error) {
	if mod == nil {
		return nil, nil, errors.New("nil IR module")
	}

	var fns []ir.IRFunction
	for _, f := range mod.Functions {
		if !f.Effectful && isWasmEligible(f) {
			fns = append(fns, f)
		}
	}
	if len(fns) == 0 {
		return nil, nil, errors.New("no pure i64/Bool functions eligible for WebAssembly codegen")
	}
	sort.Slice(fns, func(i, j int) bool { return fns[i].Name < fns[j].Name })

	funcIndex := make(map[string]uint32, len(fns))
	compiled := make([]*wasmFunc, len(fns))
	for i, f := range fns {
		funcIndex[f.Name] = uint32(i)
		wf := &wasmFunc{
			IR:        f,
			Index:     uint32(i),
			TypeIndex: uint32(i),
			LocalSlot: make(map[string]uint32),
		}
		for _, p := range f.Params {
			slot := uint32(len(wf.Locals))
			wf.Locals = append(wf.Locals, p.Name)
			wf.LocalSlot[p.Name] = slot
		}
		compiled[i] = wf
	}

	// 1. Type Section (id = 1)
	var typeSec bytes.Buffer
	writeULEB128(&typeSec, uint64(len(compiled)))
	for _, wf := range compiled {
		typeSec.WriteByte(0x60) // func type
		writeULEB128(&typeSec, uint64(len(wf.IR.Params)))
		for range wf.IR.Params {
			typeSec.WriteByte(0x7E) // i64
		}
		typeSec.WriteByte(0x01) // 1 return value (i64)
		typeSec.WriteByte(0x7E)
	}

	// 2. Function Section (id = 3)
	var fnSec bytes.Buffer
	writeULEB128(&fnSec, uint64(len(compiled)))
	for _, wf := range compiled {
		writeULEB128(&fnSec, uint64(wf.TypeIndex))
	}

	// 3. Export Section (id = 7)
	var expSec bytes.Buffer
	writeULEB128(&expSec, uint64(len(compiled)))
	exportedNames := make([]string, 0, len(compiled))
	for _, wf := range compiled {
		exportedNames = append(exportedNames, wf.IR.Name)
		writeName(&expSec, wf.IR.Name)
		expSec.WriteByte(0x00) // func export
		writeULEB128(&expSec, uint64(wf.Index))
	}

	// 4. Code Section (id = 10)
	var codeSec bytes.Buffer
	writeULEB128(&codeSec, uint64(len(compiled)))
	for _, wf := range compiled {
		bodyBytes, err := emitFuncBody(wf, funcIndex)
		if err != nil {
			return nil, nil, fmt.Errorf("wasm codegen %s: %w", wf.IR.Name, err)
		}
		writeULEB128(&codeSec, uint64(len(bodyBytes)))
		codeSec.Write(bodyBytes)
	}

	var out bytes.Buffer
	// Magic "\0asm" + version 1
	out.Write([]byte{0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00})
	writeSection(&out, 1, typeSec.Bytes())
	writeSection(&out, 3, fnSec.Bytes())
	writeSection(&out, 7, expSec.Bytes())
	writeSection(&out, 10, codeSec.Bytes())

	return out.Bytes(), exportedNames, nil
}

func isWasmEligible(fn ir.IRFunction) bool {
	if fn.ReturnType != "Int" && fn.ReturnType != "Bool" {
		return false
	}
	for _, p := range fn.Params {
		if p.Type != "Int" && p.Type != "Bool" {
			return false
		}
	}
	for _, st := range fn.Body {
		if !stmtWasmSupported(st) {
			return false
		}
	}
	return len(fn.Body) > 0
}

func stmtWasmSupported(st ir.IRStmt) bool {
	switch st.Kind {
	case "let", "assign", "return", "expr":
		if st.Expr == nil {
			return true
		}
		return exprWasmSupported(*st.Expr)
	default:
		return false
	}
}

func exprWasmSupported(e ir.IRExpr) bool {
	switch e.Kind {
	case "lit":
		return e.LitKind == "int" || e.LitKind == "bool" || e.LitKind == "duration"
	case "var":
		return true
	case "unary":
		return (e.Name == "-" || e.Name == "!") && len(e.Args) == 1 && exprWasmSupported(e.Args[0])
	case "binary":
		if len(e.Args) != 2 {
			return false
		}
		return exprWasmSupported(e.Args[0]) && exprWasmSupported(e.Args[1])
	case "call":
		for _, a := range e.Args {
			if !exprWasmSupported(a) {
				return false
			}
		}
		return true
	case "if":
		if e.Cond == nil || !exprWasmSupported(*e.Cond) {
			return false
		}
		for _, s := range e.Then {
			if !stmtWasmSupported(s) {
				return false
			}
		}
		for _, s := range e.Else {
			if !stmtWasmSupported(s) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func emitFuncBody(wf *wasmFunc, funcIndex map[string]uint32) ([]byte, error) {
	var code bytes.Buffer
	paramCount := uint32(len(wf.IR.Params))

	for i, st := range wf.IR.Body {
		keep := i == len(wf.IR.Body)-1
		if err := emitStmt(&code, wf, funcIndex, st, keep); err != nil {
			return nil, err
		}
	}
	if len(wf.IR.Body) == 0 {
		code.WriteByte(0x42) // i64.const 0
		writeSLEB128(&code, 0)
	}
	code.WriteByte(0x0B) // end function

	extraLocals := uint32(len(wf.Locals)) - paramCount
	var full bytes.Buffer
	if extraLocals == 0 {
		writeULEB128(&full, 0)
	} else {
		writeULEB128(&full, 1) // 1 local declaration group
		writeULEB128(&full, uint64(extraLocals))
		full.WriteByte(0x7E) // i64
	}
	full.Write(code.Bytes())
	return full.Bytes(), nil
}

func emitStmt(code *bytes.Buffer, wf *wasmFunc, funcIndex map[string]uint32, st ir.IRStmt, keepValue bool) error {
	switch st.Kind {
	case "let", "assign":
		if st.Expr != nil {
			if err := emitExpr(code, wf, funcIndex, *st.Expr); err != nil {
				return err
			}
		} else {
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
		}
		slot, ok := wf.LocalSlot[st.Name]
		if !ok {
			slot = uint32(len(wf.Locals))
			wf.Locals = append(wf.Locals, st.Name)
			wf.LocalSlot[st.Name] = slot
		}
		if keepValue {
			code.WriteByte(0x22) // local.tee
		} else {
			code.WriteByte(0x21) // local.set
		}
		writeULEB128(code, uint64(slot))
		return nil

	case "return":
		if st.Expr != nil {
			if err := emitExpr(code, wf, funcIndex, *st.Expr); err != nil {
				return err
			}
		} else {
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
		}
		if !keepValue {
			code.WriteByte(0x0F) // return
		}
		return nil

	case "expr":
		if st.Expr == nil {
			if keepValue {
				code.WriteByte(0x42)
				writeSLEB128(code, 0)
			}
			return nil
		}
		if err := emitExpr(code, wf, funcIndex, *st.Expr); err != nil {
			return err
		}
		if !keepValue {
			code.WriteByte(0x1A) // drop
		}
		return nil
	default:
		return fmt.Errorf("unsupported wasm statement kind %q", st.Kind)
	}
}

func emitExpr(code *bytes.Buffer, wf *wasmFunc, funcIndex map[string]uint32, expr ir.IRExpr) error {
	switch expr.Kind {
	case "lit":
		var iv int64
		switch expr.LitKind {
		case "int", "duration":
			switch v := expr.Value.(type) {
			case int64:
				iv = v
			case int:
				iv = int64(v)
			}
		case "bool":
			if b, ok := expr.Value.(bool); ok && b {
				iv = 1
			}
		}
		code.WriteByte(0x42) // i64.const
		writeSLEB128(code, iv)
		return nil

	case "var":
		slot, ok := wf.LocalSlot[expr.Name]
		if !ok {
			return fmt.Errorf("undefined wasm local %q", expr.Name)
		}
		code.WriteByte(0x20) // local.get
		writeULEB128(code, uint64(slot))
		return nil

	case "unary":
		if err := emitExpr(code, wf, funcIndex, expr.Args[0]); err != nil {
			return err
		}
		switch expr.Name {
		case "!":
			code.WriteByte(0x50) // i64.eqz
			code.WriteByte(0xAC) // i64.extend_i32_s
		case "-":
			// 0 - val
			tmpSlot := allocTempLocal(wf)
			code.WriteByte(0x21)
			writeULEB128(code, uint64(tmpSlot))
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
			code.WriteByte(0x20)
			writeULEB128(code, uint64(tmpSlot))
			code.WriteByte(0x7D) // i64.sub
		}
		return nil

	case "binary":
		if err := emitExpr(code, wf, funcIndex, expr.Args[0]); err != nil {
			return err
		}
		if err := emitExpr(code, wf, funcIndex, expr.Args[1]); err != nil {
			return err
		}
		switch expr.Name {
		case "+":
			code.WriteByte(0x7C) // i64.add
		case "-":
			code.WriteByte(0x7D) // i64.sub
		case "*":
			code.WriteByte(0x7E) // i64.mul
		case "/":
			code.WriteByte(0x7F) // i64.div_s
		case "%":
			code.WriteByte(0x81) // i64.rem_s
		case "==":
			code.WriteByte(0x51) // i64.eq -> i32
			code.WriteByte(0xAC) // i64.extend_i32_s
		case "!=":
			code.WriteByte(0x52) // i64.ne
			code.WriteByte(0xAC)
		case "<":
			code.WriteByte(0x53) // i64.lt_s
			code.WriteByte(0xAC)
		case ">":
			code.WriteByte(0x55) // i64.gt_s
			code.WriteByte(0xAC)
		case "<=":
			code.WriteByte(0x57) // i64.le_s
			code.WriteByte(0xAC)
		case ">=":
			code.WriteByte(0x59) // i64.ge_s
			code.WriteByte(0xAC)
		case "&&", "and":
			code.WriteByte(0x83) // i64.and
		case "||", "or":
			code.WriteByte(0x84) // i64.or
		default:
			return fmt.Errorf("unsupported wasm binary operator %q", expr.Name)
		}
		return nil

	case "call":
		targetIdx, ok := funcIndex[expr.Name]
		if !ok {
			return fmt.Errorf("wasm cannot call unsupported function %q", expr.Name)
		}
		for _, a := range expr.Args {
			if err := emitExpr(code, wf, funcIndex, a); err != nil {
				return err
			}
		}
		code.WriteByte(0x10) // call
		writeULEB128(code, uint64(targetIdx))
		return nil

	case "if":
		if err := emitExpr(code, wf, funcIndex, *expr.Cond); err != nil {
			return err
		}
		code.WriteByte(0x51) // compare cond != 0 by emitting i64.const 0; i64.ne -> no wait: let's emit i64.const 0; i64.ne before 0x04!
		// Rewind that 0x51 byte and emit (cond != 0) cleanly!
		code.Truncate(code.Len() - 1)
		code.WriteByte(0x42) // i64.const 0
		writeSLEB128(code, 0)
		code.WriteByte(0x52) // i64.ne -> i32 condition
		code.WriteByte(0x04) // if
		code.WriteByte(0x7E) // result i64
		for i, st := range expr.Then {
			if err := emitStmt(code, wf, funcIndex, st, i == len(expr.Then)-1); err != nil {
				return err
			}
		}
		code.WriteByte(0x05) // else
		if len(expr.Else) == 0 {
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
		} else {
			for i, st := range expr.Else {
				if err := emitStmt(code, wf, funcIndex, st, i == len(expr.Else)-1); err != nil {
					return err
				}
			}
		}
		code.WriteByte(0x0B) // end
		return nil

	default:
		return fmt.Errorf("unsupported wasm expression kind %q", expr.Kind)
	}
}

func allocTempLocal(wf *wasmFunc) uint32 {
	slot := uint32(len(wf.Locals))
	wf.Locals = append(wf.Locals, fmt.Sprintf("__tmp_%d", slot))
	return slot
}

func writeSection(out *bytes.Buffer, id byte, payload []byte) {
	out.WriteByte(id)
	writeULEB128(out, uint64(len(payload)))
	out.Write(payload)
}

func writeName(out *bytes.Buffer, s string) {
	writeULEB128(out, uint64(len(s)))
	out.WriteString(s)
}

func writeULEB128(out *bytes.Buffer, v uint64) {
	for {
		b := byte(v & 0x7F)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		out.WriteByte(b)
		if v == 0 {
			break
		}
	}
}

func writeSLEB128(out *bytes.Buffer, v int64) {
	more := true
	for more {
		b := byte(v & 0x7F)
		v >>= 7
		if (v == 0 && (b&0x40) == 0) || (v == -1 && (b&0x40) != 0) {
			more = false
		} else {
			b |= 0x80
		}
		out.WriteByte(b)
	}
}
