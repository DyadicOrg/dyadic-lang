// Package wasm compiles pure deterministic Dyadic functions (Int, Float, Bool, Str,
// and bounded loops) directly into binary WebAssembly 1.0 (.wasm) modules with zero
// external toolchain dependencies.
package wasm

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/DyadicOrg/dyadic-lang/internal/ir"
)

const (
	wasmTypeI32 byte = 0x7F
	wasmTypeI64 byte = 0x7E
	wasmTypeF64 byte = 0x7C

	staticDataBase uint32 = 64
)

type wasmLocal struct {
	Name string
	Type byte
}

type wasmLoopFrame struct {
	BreakDepth    int
	ContinueDepth int
}

type wasmVariantMeta struct {
	EnumName string
	TagID    int64
	Fields   []string
}

type wasmFunc struct {
	IR                 ir.IRFunction
	Index              uint32
	TypeIndex          uint32
	Locals             []wasmLocal
	LocalSlot          map[string]uint32
	LocalKind          map[string]string // "i64" | "f64" | "str" | "bool" | "list" | "struct:<T>" | "enum:<E>"
	StringInterns      map[string]internedStr
	FuncIndex          map[string]uint32
	FnByName           map[string]ir.IRFunction
	TypeByName         map[string]ir.IRType
	EnumByName         map[string]ir.IREnum
	VariantByQual      map[string]wasmVariantMeta
	StrConcatIdx       uint32
	StrEqIdx           uint32
	AllocIdx           uint32
	IntToStrIdx        uint32
	ListPushIdx        uint32
	StrContainsIdx     uint32
	StrStartsWithIdx   uint32
	StrEndsWithIdx     uint32
	ListContainsI64Idx uint32
	ListContainsStrIdx uint32
	StrSliceIdx        uint32
	ListSliceIdx       uint32
	ListSumIdx         uint32
	ListMinIdx         uint32
	ListMaxIdx         uint32
	ListReverseIdx     uint32
	StrCmpIdx          uint32
	ListConcatIdx      uint32
	BlockDepth         int
	Loops              []wasmLoopFrame
}

type internedStr struct {
	Offset uint32
	Length uint32
}

// Compile compiles eligible pure functions in mod into binary WebAssembly 1.0 bytes.
func Compile(mod *ir.IRModule) ([]byte, []string, error) {
	if mod == nil {
		return nil, nil, errors.New("nil IR module")
	}

	typeByName := make(map[string]ir.IRType, len(mod.Types))
	for _, t := range mod.Types {
		typeByName[t.Name] = t
	}
	enumByName := make(map[string]ir.IREnum, len(mod.Enums))
	variantByQual := make(map[string]wasmVariantMeta)
	for _, ed := range mod.Enums {
		enumByName[ed.Name] = ed
		for ti, v := range ed.Variants {
			variantByQual[ed.Name+"."+v.Name] = wasmVariantMeta{
				EnumName: ed.Name,
				TagID:    int64(ti),
				Fields:   v.Fields,
			}
		}
	}

	var fns []ir.IRFunction
	eligible := make(map[string]ir.IRFunction)
	for _, f := range mod.Functions {
		if !f.Effectful && isWasmEligible(f, typeByName, enumByName) {
			fns = append(fns, f)
			eligible[f.Name] = f
		}
	}

	// Filter to fixed point so eligible functions calling non-Wasm functions don't abort build.
	for {
		changed := false
		filtered := make([]ir.IRFunction, 0, len(fns))
		nextEligible := make(map[string]ir.IRFunction, len(fns))
		for _, f := range fns {
			if allCallsAvailable(f.Body, eligible, variantByQual) {
				filtered = append(filtered, f)
				nextEligible[f.Name] = f
			} else {
				changed = true
			}
		}
		fns = filtered
		eligible = nextEligible
		if !changed {
			break
		}
	}

	if len(fns) == 0 {
		return nil, nil, errors.New("no pure Int/Float/Bool/Str functions eligible for WebAssembly codegen")
	}
	sort.Slice(fns, func(i, j int) bool { return fns[i].Name < fns[j].Name })

	// Collect interned strings and decide whether linear memory / heap helpers are required.
	stringPool := make(map[string]internedStr)
	var staticData bytes.Buffer
	needMemory := false

	internString := func(s string) {
		if _, ok := stringPool[s]; ok {
			return
		}
		off := staticDataBase + uint32(staticData.Len())
		staticData.WriteString(s)
		stringPool[s] = internedStr{Offset: off, Length: uint32(len(s))}
	}

	for _, f := range fns {
		if f.ReturnType == "Str" || usesHeapType(f.ReturnType, typeByName, enumByName) {
			needMemory = true
		}
		for _, p := range f.Params {
			if p.Type == "Str" || usesHeapType(p.Type, typeByName, enumByName) {
				needMemory = true
			}
		}
		if scanStringsAndHeap(f.Body, internString) {
			needMemory = true
		}
	}
	if needMemory {
		internString("true")
		internString("false")
	}

	// Align heapStart to 8 bytes after staticDataBase + staticData.
	heapStart := uint64(staticDataBase) + uint64(staticData.Len())
	heapStart = (heapStart + 7) &^ uint64(7)
	if heapStart < 64 {
		heapStart = 64
	}

	funcIndex := make(map[string]uint32, len(fns))
	compiled := make([]*wasmFunc, len(fns))
	strConcatIdx := uint32(len(fns))
	strEqIdx := uint32(len(fns) + 1)
	allocIdx := uint32(len(fns) + 2)
	intToStrIdx := uint32(len(fns) + 3)
	listPushIdx := uint32(len(fns) + 4)
	strContainsIdx := uint32(len(fns) + 5)
	strStartsWithIdx := uint32(len(fns) + 6)
	strEndsWithIdx := uint32(len(fns) + 7)
	listContainsI64Idx := uint32(len(fns) + 8)
	listContainsStrIdx := uint32(len(fns) + 9)
	strSliceIdx := uint32(len(fns) + 10)
	listSliceIdx := uint32(len(fns) + 11)
	listSumIdx := uint32(len(fns) + 12)
	listMinIdx := uint32(len(fns) + 13)
	listMaxIdx := uint32(len(fns) + 14)
	listReverseIdx := uint32(len(fns) + 15)
	strCmpIdx := uint32(len(fns) + 16)
	listConcatIdx := uint32(len(fns) + 17)

	for i, f := range fns {
		funcIndex[f.Name] = uint32(i)
		wf := &wasmFunc{
			IR:                 f,
			Index:              uint32(i),
			TypeIndex:          uint32(i),
			LocalSlot:          make(map[string]uint32),
			LocalKind:          make(map[string]string),
			StringInterns:      stringPool,
			FuncIndex:          funcIndex,
			FnByName:           eligible,
			TypeByName:         typeByName,
			EnumByName:         enumByName,
			VariantByQual:      variantByQual,
			StrConcatIdx:       strConcatIdx,
			StrEqIdx:           strEqIdx,
			AllocIdx:           allocIdx,
			IntToStrIdx:        intToStrIdx,
			ListPushIdx:        listPushIdx,
			StrContainsIdx:     strContainsIdx,
			StrStartsWithIdx:   strStartsWithIdx,
			StrEndsWithIdx:     strEndsWithIdx,
			ListContainsI64Idx: listContainsI64Idx,
			ListContainsStrIdx: listContainsStrIdx,
			StrSliceIdx:        strSliceIdx,
			ListSliceIdx:       listSliceIdx,
			ListSumIdx:         listSumIdx,
			ListMinIdx:         listMinIdx,
			ListMaxIdx:         listMaxIdx,
			ListReverseIdx:     listReverseIdx,
			StrCmpIdx:          strCmpIdx,
			ListConcatIdx:      listConcatIdx,
		}
		for _, p := range f.Params {
			slot := uint32(len(wf.Locals))
			valType := wasmTypeOf(p.Type)
			wf.Locals = append(wf.Locals, wasmLocal{Name: p.Name, Type: valType})
			wf.LocalSlot[p.Name] = slot
			wf.LocalKind[p.Name] = semanticKindOf(p.Type, typeByName, enumByName)
		}
		compiled[i] = wf
	}

	totalFuncs := len(compiled)
	helperType2Idx := uint32(len(compiled))
	helperType1Idx := uint32(len(compiled) + 1)
	helperType3Idx := uint32(len(compiled) + 2)
	if needMemory {
		totalFuncs += 18
	}

	// 1. Type Section (id = 1)
	var typeSec bytes.Buffer
	numTypes := len(compiled)
	if needMemory {
		numTypes += 3
	}
	writeULEB128(&typeSec, uint64(numTypes))
	for _, wf := range compiled {
		typeSec.WriteByte(0x60) // func type
		writeULEB128(&typeSec, uint64(len(wf.IR.Params)))
		for _, p := range wf.IR.Params {
			typeSec.WriteByte(wasmTypeOf(p.Type))
		}
		typeSec.WriteByte(0x01)
		typeSec.WriteByte(wasmTypeOf(wf.IR.ReturnType))
	}
	if needMemory {
		// helperType2Idx: (i64, i64) -> i64
		typeSec.WriteByte(0x60)
		writeULEB128(&typeSec, 2)
		typeSec.WriteByte(wasmTypeI64)
		typeSec.WriteByte(wasmTypeI64)
		typeSec.WriteByte(0x01)
		typeSec.WriteByte(wasmTypeI64)

		// helperType1Idx: (i64) -> i64
		typeSec.WriteByte(0x60)
		writeULEB128(&typeSec, 1)
		typeSec.WriteByte(wasmTypeI64)
		typeSec.WriteByte(0x01)
		typeSec.WriteByte(wasmTypeI64)

		// helperType3Idx: (i64, i64, i64) -> i64
		typeSec.WriteByte(0x60)
		writeULEB128(&typeSec, 3)
		typeSec.WriteByte(wasmTypeI64)
		typeSec.WriteByte(wasmTypeI64)
		typeSec.WriteByte(wasmTypeI64)
		typeSec.WriteByte(0x01)
		typeSec.WriteByte(wasmTypeI64)
	}

	// 2. Function Section (id = 3)
	var fnSec bytes.Buffer
	writeULEB128(&fnSec, uint64(totalFuncs))
	for _, wf := range compiled {
		writeULEB128(&fnSec, uint64(wf.TypeIndex))
	}
	if needMemory {
		writeULEB128(&fnSec, uint64(helperType2Idx)) // __str_concat
		writeULEB128(&fnSec, uint64(helperType2Idx)) // __str_eq
		writeULEB128(&fnSec, uint64(helperType1Idx)) // __alloc
		writeULEB128(&fnSec, uint64(helperType1Idx)) // __int_to_str
		writeULEB128(&fnSec, uint64(helperType2Idx)) // __list_push
		writeULEB128(&fnSec, uint64(helperType2Idx)) // __str_contains
		writeULEB128(&fnSec, uint64(helperType2Idx)) // __str_starts_with
		writeULEB128(&fnSec, uint64(helperType2Idx)) // __str_ends_with
		writeULEB128(&fnSec, uint64(helperType2Idx)) // __list_contains_i64
		writeULEB128(&fnSec, uint64(helperType2Idx)) // __list_contains_str
		writeULEB128(&fnSec, uint64(helperType3Idx)) // __str_slice
		writeULEB128(&fnSec, uint64(helperType3Idx)) // __list_slice
		writeULEB128(&fnSec, uint64(helperType1Idx)) // __list_sum
		writeULEB128(&fnSec, uint64(helperType1Idx)) // __list_min
		writeULEB128(&fnSec, uint64(helperType1Idx)) // __list_max
		writeULEB128(&fnSec, uint64(helperType1Idx)) // __list_reverse
		writeULEB128(&fnSec, uint64(helperType2Idx)) // __str_cmp
		writeULEB128(&fnSec, uint64(helperType2Idx)) // __list_concat
	}

	// 3. Memory Section (id = 5) & Global Section (id = 6) if strings enabled
	var memSec, globalSec, dataSec bytes.Buffer
	if needMemory {
		// 1 linear memory: min 4 pages (256 KiB), unbounded max
		writeULEB128(&memSec, 1)
		memSec.WriteByte(0x00)
		writeULEB128(&memSec, 4)

		// 1 mutable i64 global: $heap = heapStart
		writeULEB128(&globalSec, 1)
		globalSec.WriteByte(wasmTypeI64)
		globalSec.WriteByte(0x01) // mutable
		globalSec.WriteByte(0x42) // i64.const
		writeSLEB128(&globalSec, int64(heapStart))
		globalSec.WriteByte(0x0B) // end

		if staticData.Len() > 0 {
			writeULEB128(&dataSec, 1)
			dataSec.WriteByte(0x00) // active memory 0
			dataSec.WriteByte(0x41) // i32.const offset
			writeSLEB128(&dataSec, int64(staticDataBase))
			dataSec.WriteByte(0x0B) // end
			writeULEB128(&dataSec, uint64(staticData.Len()))
			dataSec.Write(staticData.Bytes())
		}
	}

	// 4. Export Section (id = 7)
	var expSec bytes.Buffer
	numExports := len(compiled)
	if needMemory {
		numExports++
	}
	writeULEB128(&expSec, uint64(numExports))
	exportedNames := make([]string, 0, len(compiled))
	for _, wf := range compiled {
		exportedNames = append(exportedNames, wf.IR.Name)
		writeName(&expSec, wf.IR.Name)
		expSec.WriteByte(0x00) // func export
		writeULEB128(&expSec, uint64(wf.Index))
	}
	if needMemory {
		writeName(&expSec, "memory")
		expSec.WriteByte(0x02) // memory export
		writeULEB128(&expSec, 0)
	}

	// 5. Code Section (id = 10)
	var codeSec bytes.Buffer
	writeULEB128(&codeSec, uint64(totalFuncs))
	for _, wf := range compiled {
		bodyBytes, err := emitFuncBody(wf)
		if err != nil {
			return nil, nil, fmt.Errorf("wasm codegen %s: %w", wf.IR.Name, err)
		}
		writeULEB128(&codeSec, uint64(len(bodyBytes)))
		codeSec.Write(bodyBytes)
	}
	if needMemory {
		concatBytes := emitStrConcatHelper()
		writeULEB128(&codeSec, uint64(len(concatBytes)))
		codeSec.Write(concatBytes)

		eqBytes := emitStrEqHelper()
		writeULEB128(&codeSec, uint64(len(eqBytes)))
		codeSec.Write(eqBytes)

		allocBytes := emitAllocHelper()
		writeULEB128(&codeSec, uint64(len(allocBytes)))
		codeSec.Write(allocBytes)

		itosBytes := emitIntToStrHelper(allocIdx)
		writeULEB128(&codeSec, uint64(len(itosBytes)))
		codeSec.Write(itosBytes)

		pushBytes := emitListPushHelper(allocIdx)
		writeULEB128(&codeSec, uint64(len(pushBytes)))
		codeSec.Write(pushBytes)

		for _, helperBytes := range [][]byte{
			emitStrContainsHelper(),
			emitStrStartsWithHelper(),
			emitStrEndsWithHelper(),
			emitListContainsI64Helper(),
			emitListContainsStrHelper(strEqIdx),
			emitStrSliceHelper(),
			emitListSliceHelper(allocIdx),
			emitListSumHelper(),
			emitListExtremumHelper(false),
			emitListExtremumHelper(true),
			emitListReverseHelper(allocIdx),
			emitStrCmpHelper(),
			emitListConcatHelper(allocIdx),
		} {
			writeULEB128(&codeSec, uint64(len(helperBytes)))
			codeSec.Write(helperBytes)
		}
	}

	var out bytes.Buffer
	// Magic "\0asm" + version 1
	out.Write([]byte{0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00})
	writeSection(&out, 1, typeSec.Bytes())
	writeSection(&out, 3, fnSec.Bytes())
	if needMemory {
		writeSection(&out, 5, memSec.Bytes())
		writeSection(&out, 6, globalSec.Bytes())
	}
	writeSection(&out, 7, expSec.Bytes())
	writeSection(&out, 10, codeSec.Bytes())
	if needMemory && dataSec.Len() > 0 {
		writeSection(&out, 11, dataSec.Bytes())
	}

	return out.Bytes(), exportedNames, nil
}

func baseTypeName(dyType string) string {
	s := strings.TrimSpace(dyType)
	if idx := strings.IndexByte(s, '<'); idx >= 0 {
		return s[:idx]
	}
	return s
}

func wasmTypeOf(dyType string) byte {
	if dyType == "Float" {
		return wasmTypeF64
	}
	return wasmTypeI64
}

func typeArgsOf(dyType string) []string {
	s := strings.TrimSpace(dyType)
	lt := strings.IndexByte(s, '<')
	gt := strings.LastIndexByte(s, '>')
	if lt < 0 || gt <= lt {
		return nil
	}
	inner := s[lt+1 : gt]
	var out []string
	depth := 0
	start := 0
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '<':
			depth++
		case '>':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				if part := strings.TrimSpace(inner[start:i]); part != "" {
					out = append(out, part)
				}
				start = i + 1
			}
		}
	}
	if part := strings.TrimSpace(inner[start:]); part != "" {
		out = append(out, part)
	}
	return out
}

func listElemKind(kind string) string {
	if strings.HasPrefix(kind, "list:") {
		return strings.TrimPrefix(kind, "list:")
	}
	return ""
}

func enumNameOfKind(kind string) string {
	rest := strings.TrimPrefix(kind, "enum:")
	if idx := strings.IndexByte(rest, ':'); idx >= 0 {
		return rest[:idx]
	}
	return rest
}

func enumInnerKind(kind string) string {
	rest := strings.TrimPrefix(kind, "enum:")
	if idx := strings.IndexByte(rest, ':'); idx >= 0 {
		return rest[idx+1:]
	}
	return ""
}

func semanticKindOf(dyType string, typeByName map[string]ir.IRType, enumByName map[string]ir.IREnum) string {
	switch dyType {
	case "Float":
		return "f64"
	case "Str":
		return "str"
	case "Bool":
		return "bool"
	}
	base := baseTypeName(dyType)
	if base == "List" {
		if targs := typeArgsOf(dyType); len(targs) >= 1 {
			return "list:" + semanticKindOf(targs[0], typeByName, enumByName)
		}
		return "list"
	}
	if _, ok := typeByName[base]; ok {
		return "struct:" + base
	}
	if _, ok := enumByName[base]; ok {
		if targs := typeArgsOf(dyType); len(targs) >= 1 {
			return "enum:" + base + ":" + semanticKindOf(targs[0], typeByName, enumByName)
		}
		return "enum:" + base
	}
	return "i64"
}

func usesHeapType(dyType string, typeByName map[string]ir.IRType, enumByName map[string]ir.IREnum) bool {
	base := baseTypeName(dyType)
	if base == "List" {
		return true
	}
	if _, ok := typeByName[base]; ok {
		return true
	}
	if _, ok := enumByName[base]; ok {
		return true
	}
	return false
}

func isWasmType(dyType string, typeByName map[string]ir.IRType, enumByName map[string]ir.IREnum) bool {
	if dyType == "Int" || dyType == "Bool" || dyType == "Float" || dyType == "Str" || dyType == "Duration" || dyType == "Void" || dyType == "Any" {
		return true
	}
	base := baseTypeName(dyType)
	if base == "List" {
		return true
	}
	if _, ok := typeByName[base]; ok {
		return true
	}
	if _, ok := enumByName[base]; ok {
		return true
	}
	return false
}

func isWasmEligible(fn ir.IRFunction, typeByName map[string]ir.IRType, enumByName map[string]ir.IREnum) bool {
	if !isWasmType(fn.ReturnType, typeByName, enumByName) {
		return false
	}
	for _, p := range fn.Params {
		if !isWasmType(p.Type, typeByName, enumByName) {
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
	case "index_assign":
		for _, a := range st.Args {
			if !exprWasmSupported(a) {
				return false
			}
		}
		return len(st.Args) >= 3
	case "field_assign":
		for _, a := range st.Args {
			if !exprWasmSupported(a) {
				return false
			}
		}
		return len(st.Args) >= 2
	case "break", "continue":
		return true
	case "while":
		if st.Expr == nil || !exprWasmSupported(*st.Expr) {
			return false
		}
		for _, bst := range st.Body {
			if !stmtWasmSupported(bst) {
				return false
			}
		}
		return true
	case "for":
		if st.Expr == nil || !exprWasmSupported(*st.Expr) {
			return false
		}
		for _, bst := range st.Body {
			if !stmtWasmSupported(bst) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func exprWasmSupported(e ir.IRExpr) bool {
	switch e.Kind {
	case "lit":
		return e.LitKind == "int" || e.LitKind == "float" || e.LitKind == "bool" || e.LitKind == "duration" || e.LitKind == "string"
	case "var", "enum_unit":
		return true
	case "unary":
		return (e.Name == "-" || e.Name == "!") && len(e.Args) == 1 && exprWasmSupported(e.Args[0])
	case "binary":
		return len(e.Args) == 2 && exprWasmSupported(e.Args[0]) && exprWasmSupported(e.Args[1])
	case "list", "call", "try":
		for _, a := range e.Args {
			if !exprWasmSupported(a) {
				return false
			}
		}
		return true
	case "field":
		return len(e.Args) >= 1 && exprWasmSupported(e.Args[0])
	case "index":
		return len(e.Args) >= 2 && exprWasmSupported(e.Args[0]) && exprWasmSupported(e.Args[1])
	case "struct":
		for _, f := range e.Fields {
			if !exprWasmSupported(f.Value) {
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
	case "match":
		if e.Cond == nil || !exprWasmSupported(*e.Cond) {
			return false
		}
		for _, arm := range e.Arms {
			if arm.Guard != nil && !exprWasmSupported(*arm.Guard) {
				return false
			}
			for _, st := range arm.Stmts {
				if !stmtWasmSupported(st) {
					return false
				}
			}
			if arm.Body.Kind != "" && !exprWasmSupported(arm.Body) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func allCallsAvailable(stmts []ir.IRStmt, eligible map[string]ir.IRFunction, variants map[string]wasmVariantMeta) bool {
	for _, st := range stmts {
		switch st.Kind {
		case "for", "while":
			if st.Expr != nil && !exprCallsAvailable(*st.Expr, eligible, variants) {
				return false
			}
			if !allCallsAvailable(st.Body, eligible, variants) {
				return false
			}
		case "index_assign", "field_assign":
			for _, a := range st.Args {
				if !exprCallsAvailable(a, eligible, variants) {
					return false
				}
			}
		default:
			if st.Expr != nil && !exprCallsAvailable(*st.Expr, eligible, variants) {
				return false
			}
		}
	}
	return true
}

func exprCallsAvailable(e ir.IRExpr, eligible map[string]ir.IRFunction, variants map[string]wasmVariantMeta) bool {
	switch e.Kind {
	case "unary", "field", "index", "try":
		for _, a := range e.Args {
			if !exprCallsAvailable(a, eligible, variants) {
				return false
			}
		}
		return true
	case "binary", "list":
		for _, a := range e.Args {
			if !exprCallsAvailable(a, eligible, variants) {
				return false
			}
		}
		return true
	case "struct":
		for _, f := range e.Fields {
			if !exprCallsAvailable(f.Value, eligible, variants) {
				return false
			}
		}
		return true
	case "call":
		for _, a := range e.Args {
			if !exprCallsAvailable(a, eligible, variants) {
				return false
			}
		}
		switch e.Name {
		case "len", "str_len", "int", "float", "str", "to_str", "push", "range", "contains", "contains_str", "starts_with", "ends_with", "slice", "sum", "min", "max", "reverse", "concat":
			return true
		default:
			if _, ok := eligible[e.Name]; ok {
				return true
			}
			_, okVar := variants[e.Name]
			return okVar
		}
	case "if":
		if e.Cond != nil && !exprCallsAvailable(*e.Cond, eligible, variants) {
			return false
		}
		return allCallsAvailable(e.Then, eligible, variants) && allCallsAvailable(e.Else, eligible, variants)
	case "match":
		if e.Cond != nil && !exprCallsAvailable(*e.Cond, eligible, variants) {
			return false
		}
		for _, arm := range e.Arms {
			if arm.Guard != nil && !exprCallsAvailable(*arm.Guard, eligible, variants) {
				return false
			}
			if !allCallsAvailable(arm.Stmts, eligible, variants) {
				return false
			}
			if arm.Body.Kind != "" && !exprCallsAvailable(arm.Body, eligible, variants) {
				return false
			}
		}
		return true
	default:
		return true
	}
}

func scanStringsAndHeap(stmts []ir.IRStmt, intern func(string)) bool {
	found := false
	for _, st := range stmts {
		switch st.Kind {
		case "index_assign", "field_assign":
			found = true
			for _, a := range st.Args {
				if scanExprStringsAndHeap(a, intern) {
					found = true
				}
			}
		default:
			if st.Expr != nil && scanExprStringsAndHeap(*st.Expr, intern) {
				found = true
			}
		}
		if len(st.Body) > 0 && scanStringsAndHeap(st.Body, intern) {
			found = true
		}
	}
	return found
}

func scanExprStringsAndHeap(e ir.IRExpr, intern func(string)) bool {
	found := false
	switch e.Kind {
	case "lit":
		if e.LitKind == "string" {
			intern(fmt.Sprint(e.Value))
			found = true
		}
	case "list", "struct", "enum_unit", "try":
		found = true
		for _, a := range e.Args {
			scanExprStringsAndHeap(a, intern)
		}
		for _, f := range e.Fields {
			scanExprStringsAndHeap(f.Value, intern)
		}
	case "unary", "binary", "field", "index":
		for _, a := range e.Args {
			if scanExprStringsAndHeap(a, intern) {
				found = true
			}
		}
	case "call":
		switch e.Name {
		case "str", "to_str", "push", "range", "contains", "contains_str", "starts_with", "ends_with", "slice", "sum", "min", "max", "reverse", "concat":
			found = true
		default:
			if strings.Contains(e.Name, ".") {
				found = true
			}
		}
		for _, a := range e.Args {
			if scanExprStringsAndHeap(a, intern) {
				found = true
			}
		}
	case "if":
		if e.Cond != nil && scanExprStringsAndHeap(*e.Cond, intern) {
			found = true
		}
		if scanStringsAndHeap(e.Then, intern) {
			found = true
		}
		if scanStringsAndHeap(e.Else, intern) {
			found = true
		}
	case "match":
		if e.Cond != nil && scanExprStringsAndHeap(*e.Cond, intern) {
			found = true
		}
		for _, arm := range e.Arms {
			if arm.LitKind == "string" {
				intern(arm.Pattern)
				found = true
			}
			if arm.Guard != nil && scanExprStringsAndHeap(*arm.Guard, intern) {
				found = true
			}
			if scanStringsAndHeap(arm.Stmts, intern) {
				found = true
			}
			if arm.Body.Kind != "" && scanExprStringsAndHeap(arm.Body, intern) {
				found = true
			}
		}
	}
	return found
}

func emitFuncBody(wf *wasmFunc) ([]byte, error) {
	var code bytes.Buffer
	paramCount := uint32(len(wf.IR.Params))

	for i, st := range wf.IR.Body {
		keep := i == len(wf.IR.Body)-1
		if err := emitStmt(&code, wf, st, keep); err != nil {
			return nil, err
		}
	}
	if len(wf.IR.Body) == 0 {
		if wf.IR.ReturnType == "Float" {
			emitF64Const(&code, 0)
		} else {
			code.WriteByte(0x42)
			writeSLEB128(&code, 0)
		}
	}
	code.WriteByte(0x0B) // end function

	type localGroup struct {
		count uint32
		typ   byte
	}
	var groups []localGroup
	for _, loc := range wf.Locals[paramCount:] {
		if len(groups) > 0 && groups[len(groups)-1].typ == loc.Type {
			groups[len(groups)-1].count++
		} else {
			groups = append(groups, localGroup{count: 1, typ: loc.Type})
		}
	}

	var full bytes.Buffer
	writeULEB128(&full, uint64(len(groups)))
	for _, g := range groups {
		writeULEB128(&full, uint64(g.count))
		full.WriteByte(g.typ)
	}
	full.Write(code.Bytes())
	return full.Bytes(), nil
}

func (wf *wasmFunc) ensureLocal(name string, kind string) uint32 {
	if slot, ok := wf.LocalSlot[name]; ok {
		return slot
	}
	slot := uint32(len(wf.Locals))
	typ := wasmTypeI64
	if kind == "f64" {
		typ = wasmTypeF64
	}
	wf.Locals = append(wf.Locals, wasmLocal{Name: name, Type: typ})
	wf.LocalSlot[name] = slot
	wf.LocalKind[name] = kind
	return slot
}

func (wf *wasmFunc) allocTemp(typ byte) uint32 {
	slot := uint32(len(wf.Locals))
	wf.Locals = append(wf.Locals, wasmLocal{Name: fmt.Sprintf("__tmp_%d", slot), Type: typ})
	return slot
}

func inferExprKind(wf *wasmFunc, expr ir.IRExpr) string {
	switch expr.Kind {
	case "lit":
		switch expr.LitKind {
		case "float":
			return "f64"
		case "string":
			return "str"
		case "bool":
			return "bool"
		default:
			return "i64"
		}
	case "var":
		if k, ok := wf.LocalKind[expr.Name]; ok && k != "" {
			return k
		}
		return "i64"
	case "unary":
		if expr.Name == "!" {
			return "bool"
		}
		return inferExprKind(wf, expr.Args[0])
	case "binary":
		switch expr.Name {
		case "==", "!=", "<", "<=", ">", ">=", "&&", "||", "and", "or":
			return "bool"
		case "%":
			return "i64"
		default:
			lk := inferExprKind(wf, expr.Args[0])
			rk := inferExprKind(wf, expr.Args[1])
			if expr.Name == "+" && (lk == "str" || rk == "str") {
				return "str"
			}
			if lk == "f64" || rk == "f64" {
				return "f64"
			}
			return "i64"
		}
	case "list":
		if len(expr.Args) > 0 {
			return "list:" + inferExprKind(wf, expr.Args[0])
		}
		return "list"
	case "struct":
		return "struct:" + expr.Name
	case "enum_unit":
		if dot := strings.LastIndexByte(expr.Name, '.'); dot > 0 {
			return "enum:" + expr.Name[:dot]
		}
		return "i64"
	case "field":
		if len(expr.Args) > 0 {
			tk := inferExprKind(wf, expr.Args[0])
			if strings.HasPrefix(tk, "struct:") {
				tname := strings.TrimPrefix(tk, "struct:")
				if ti, ok := wf.TypeByName[tname]; ok {
					for _, f := range ti.Fields {
						if f.Name == expr.Name {
							return semanticKindOf(f.Type, wf.TypeByName, wf.EnumByName)
						}
					}
				}
			}
		}
		return "i64"
	case "index":
		if len(expr.Args) > 0 {
			if elem := listElemKind(inferExprKind(wf, expr.Args[0])); elem != "" {
				return elem
			}
		}
		return "i64"
	case "call":
		switch expr.Name {
		case "len", "str_len", "int", "sum", "min", "max":
			return "i64"
		case "contains", "contains_str", "starts_with", "ends_with":
			return "bool"
		case "float":
			return "f64"
		case "str", "to_str":
			return "str"
		case "concat":
			if len(expr.Args) > 0 {
				return inferExprKind(wf, expr.Args[0])
			}
			return "str"
		case "push":
			if len(expr.Args) >= 2 {
				k0 := inferExprKind(wf, expr.Args[0])
				if k0 == "list" || k0 == "i64" {
					return "list:" + inferExprKind(wf, expr.Args[1])
				}
				return k0
			}
			return "list"
		case "range":
			return "list:i64"
		case "reverse", "slice":
			if len(expr.Args) > 0 {
				return inferExprKind(wf, expr.Args[0])
			}
			return "str"
		default:
			if dot := strings.LastIndexByte(expr.Name, '.'); dot > 0 {
				if _, ok := wf.VariantByQual[expr.Name]; ok {
					ename := expr.Name[:dot]
					if len(expr.Args) > 0 {
						return "enum:" + ename + ":" + inferExprKind(wf, expr.Args[0])
					}
					return "enum:" + ename
				}
			}
			if fn, ok := wf.FnByName[expr.Name]; ok {
				return semanticKindOf(fn.ReturnType, wf.TypeByName, wf.EnumByName)
			}
			return "i64"
		}
	case "try":
		if len(expr.Args) > 0 {
			if inner := enumInnerKind(inferExprKind(wf, expr.Args[0])); inner != "" {
				return inner
			}
		}
		return "i64"
	case "if":
		thenK := "i64"
		if len(expr.Then) > 0 {
			last := expr.Then[len(expr.Then)-1]
			if last.Expr != nil {
				thenK = inferExprKind(wf, *last.Expr)
			}
		}
		elseK := "i64"
		if len(expr.Else) > 0 {
			last := expr.Else[len(expr.Else)-1]
			if last.Expr != nil {
				elseK = inferExprKind(wf, *last.Expr)
			}
		}
		if (thenK == "i64" || (strings.HasPrefix(thenK, "enum:") && enumInnerKind(thenK) == "")) &&
			elseK != "i64" && (!strings.HasPrefix(thenK, "enum:") || enumInnerKind(elseK) != "") {
			return elseK
		}
		return thenK
	case "match":
		return inferMatchKind(wf, expr)
	default:
		return "i64"
	}
}

func emitStmt(code *bytes.Buffer, wf *wasmFunc, st ir.IRStmt, keepValue bool) error {
	switch st.Kind {
	case "let", "assign":
		kind := "i64"
		if st.Expr != nil {
			kind = inferExprKind(wf, *st.Expr)
			if err := emitExpr(code, wf, *st.Expr); err != nil {
				return err
			}
		} else {
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
		}
		slot := wf.ensureLocal(st.Name, kind)
		if keepValue {
			code.WriteByte(0x22) // local.tee
		} else {
			code.WriteByte(0x21) // local.set
		}
		writeULEB128(code, uint64(slot))
		return nil

	case "for":
		if err := emitForStmt(code, wf, st); err != nil {
			return err
		}
		if keepValue {
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
		}
		return nil

	case "while":
		if err := emitWhileStmt(code, wf, st); err != nil {
			return err
		}
		if keepValue {
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
		}
		return nil

	case "break":
		if len(wf.Loops) == 0 {
			return errors.New("break outside of loop in wasm")
		}
		target := wf.Loops[len(wf.Loops)-1].BreakDepth
		code.WriteByte(0x0C) // br
		writeULEB128(code, uint64(wf.BlockDepth-target))
		return nil

	case "continue":
		if len(wf.Loops) == 0 {
			return errors.New("continue outside of loop in wasm")
		}
		target := wf.Loops[len(wf.Loops)-1].ContinueDepth
		code.WriteByte(0x0C) // br
		writeULEB128(code, uint64(wf.BlockDepth-target))
		return nil

	case "index_assign":
		if len(st.Args) < 3 {
			return errors.New("index_assign expects (target, index, value)")
		}
		hdrSlot := wf.allocTemp(wasmTypeI64)
		idxSlot := wf.allocTemp(wasmTypeI64)
		valSlot := wf.allocTemp(wasmTypeI64)
		if err := emitExpr(code, wf, st.Args[0]); err != nil {
			return err
		}
		code.WriteByte(0x21)
		writeULEB128(code, uint64(hdrSlot))
		if err := emitExpr(code, wf, st.Args[1]); err != nil {
			return err
		}
		code.WriteByte(0x21)
		writeULEB128(code, uint64(idxSlot))
		if err := emitExpr(code, wf, st.Args[2]); err != nil {
			return err
		}
		if inferExprKind(wf, st.Args[2]) == "f64" {
			code.WriteByte(0xBD) // i64.reinterpret_f64
		}
		code.WriteByte(0x21)
		writeULEB128(code, uint64(valSlot))

		// Bounds check: idx < 0 || idx >= i64.load(hdr) => trap
		code.WriteByte(0x20)
		writeULEB128(code, uint64(idxSlot))
		code.WriteByte(0x42)
		writeSLEB128(code, 0)
		code.WriteByte(0x53) // i64.lt_s
		code.WriteByte(0x20)
		writeULEB128(code, uint64(idxSlot))
		code.WriteByte(0x20)
		writeULEB128(code, uint64(hdrSlot))
		code.WriteByte(0xA7)
		code.WriteByte(0x29) // i64.load(len)
		code.WriteByte(0x03)
		code.WriteByte(0x00)
		code.WriteByte(0x59) // i64.ge_s
		code.WriteByte(0x72) // i32.or
		code.WriteByte(0x04)
		code.WriteByte(0x40)
		code.WriteByte(0x00) // unreachable
		code.WriteByte(0x0B)

		// store val at dataPtr + idx*8
		code.WriteByte(0x20)
		writeULEB128(code, uint64(hdrSlot))
		code.WriteByte(0x42)
		writeSLEB128(code, 8)
		code.WriteByte(0x7C)
		code.WriteByte(0xA7)
		code.WriteByte(0x29) // dataPtr
		code.WriteByte(0x03)
		code.WriteByte(0x00)
		code.WriteByte(0x20)
		writeULEB128(code, uint64(idxSlot))
		code.WriteByte(0x42)
		writeSLEB128(code, 8)
		code.WriteByte(0x7E)
		code.WriteByte(0x7C)
		code.WriteByte(0xA7)
		code.WriteByte(0x20)
		writeULEB128(code, uint64(valSlot))
		code.WriteByte(0x37) // i64.store
		code.WriteByte(0x03)
		code.WriteByte(0x00)
		if keepValue {
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
		}
		return nil

	case "field_assign":
		if len(st.Args) < 2 {
			return errors.New("field_assign expects (target, value)")
		}
		tk := inferExprKind(wf, st.Args[0])
		if !strings.HasPrefix(tk, "struct:") {
			return fmt.Errorf("wasm field_assign requires typed struct target, got %q", tk)
		}
		ti, ok := wf.TypeByName[strings.TrimPrefix(tk, "struct:")]
		if !ok {
			return fmt.Errorf("wasm unknown struct %q", tk)
		}
		fieldIdx := -1
		for fi, f := range ti.Fields {
			if f.Name == st.IndexName {
				fieldIdx = fi
				break
			}
		}
		if fieldIdx < 0 {
			return fmt.Errorf("struct %s has no field %q", ti.Name, st.IndexName)
		}
		if err := emitExpr(code, wf, st.Args[0]); err != nil {
			return err
		}
		if fieldIdx > 0 {
			code.WriteByte(0x42)
			writeSLEB128(code, int64(fieldIdx*8))
			code.WriteByte(0x7C)
		}
		code.WriteByte(0xA7) // i32.wrap_i64
		if err := emitExpr(code, wf, st.Args[1]); err != nil {
			return err
		}
		if inferExprKind(wf, st.Args[1]) == "f64" {
			code.WriteByte(0xBD) // i64.reinterpret_f64
		}
		code.WriteByte(0x37) // i64.store
		code.WriteByte(0x03)
		code.WriteByte(0x00)
		if keepValue {
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
		}
		return nil

	case "return":
		if st.Expr != nil {
			if err := emitExpr(code, wf, *st.Expr); err != nil {
				return err
			}
		} else {
			if wf.IR.ReturnType == "Float" {
				emitF64Const(code, 0)
			} else {
				code.WriteByte(0x42)
				writeSLEB128(code, 0)
			}
		}
		code.WriteByte(0x0F) // return
		return nil

	case "expr":
		if st.Expr == nil {
			if keepValue {
				code.WriteByte(0x42)
				writeSLEB128(code, 0)
			}
			return nil
		}
		if err := emitExpr(code, wf, *st.Expr); err != nil {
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

func emitForStmt(code *bytes.Buffer, wf *wasmFunc, st ir.IRStmt) error {
	if st.Expr == nil {
		return errors.New("for loop missing iterable expression")
	}

	if st.Expr.Kind == "call" && st.Expr.Name == "range" {
		// Direct counting loop below
	} else {
		// Dynamic heap list iteration (works for both list literals and List variables/expressions).
		hdrSlot := wf.allocTemp(wasmTypeI64)
		lenSlot := wf.allocTemp(wasmTypeI64)
		dataSlot := wf.allocTemp(wasmTypeI64)
		curSlot := wf.allocTemp(wasmTypeI64)

		if err := emitExpr(code, wf, *st.Expr); err != nil {
			return err
		}
		code.WriteByte(0x22)
		writeULEB128(code, uint64(hdrSlot))
		code.WriteByte(0xA7)
		code.WriteByte(0x29) // i64.load(hdr+0) -> len
		code.WriteByte(0x03)
		code.WriteByte(0x00)
		code.WriteByte(0x21)
		writeULEB128(code, uint64(lenSlot))

		code.WriteByte(0x20)
		writeULEB128(code, uint64(hdrSlot))
		code.WriteByte(0x42)
		writeSLEB128(code, 8)
		code.WriteByte(0x7C)
		code.WriteByte(0xA7)
		code.WriteByte(0x29) // i64.load(hdr+8) -> dataPtr
		code.WriteByte(0x03)
		code.WriteByte(0x00)
		code.WriteByte(0x21)
		writeULEB128(code, uint64(dataSlot))

		code.WriteByte(0x42)
		writeSLEB128(code, 0)
		code.WriteByte(0x21)
		writeULEB128(code, uint64(curSlot))

		elemKind := "i64"
		if ek := listElemKind(inferExprKind(wf, *st.Expr)); ek != "" {
			elemKind = ek
		} else if st.Expr.Kind == "list" && len(st.Expr.Args) > 0 {
			elemKind = inferExprKind(wf, st.Expr.Args[0])
		}
		varSlot := wf.ensureLocal(st.Name, elemKind)
		var idxSlot uint32
		if st.IndexName != "" {
			idxSlot = wf.ensureLocal(st.IndexName, "i64")
		}

		wf.BlockDepth++
		code.WriteByte(0x02) // block $break
		code.WriteByte(0x40)
		breakDepth := wf.BlockDepth

		wf.BlockDepth++
		code.WriteByte(0x03) // loop $top
		code.WriteByte(0x40)
		topDepth := wf.BlockDepth

		code.WriteByte(0x20)
		writeULEB128(code, uint64(curSlot))
		code.WriteByte(0x20)
		writeULEB128(code, uint64(lenSlot))
		code.WriteByte(0x59) // ge_s
		code.WriteByte(0x0D)
		writeULEB128(code, uint64(wf.BlockDepth-breakDepth))

		// var = load(dataSlot + cur*8)
		code.WriteByte(0x20)
		writeULEB128(code, uint64(dataSlot))
		code.WriteByte(0x20)
		writeULEB128(code, uint64(curSlot))
		code.WriteByte(0x42)
		writeSLEB128(code, 8)
		code.WriteByte(0x7E)
		code.WriteByte(0x7C)
		code.WriteByte(0xA7)
		code.WriteByte(0x29)
		code.WriteByte(0x03)
		code.WriteByte(0x00)
		if elemKind == "f64" {
			code.WriteByte(0xBF)
		}
		code.WriteByte(0x21)
		writeULEB128(code, uint64(varSlot))

		if st.IndexName != "" {
			code.WriteByte(0x20)
			writeULEB128(code, uint64(curSlot))
			code.WriteByte(0x21)
			writeULEB128(code, uint64(idxSlot))
		}

		wf.BlockDepth++
		code.WriteByte(0x02) // block $cont
		code.WriteByte(0x40)
		contDepth := wf.BlockDepth
		wf.Loops = append(wf.Loops, wasmLoopFrame{BreakDepth: breakDepth, ContinueDepth: contDepth})
		for _, bst := range st.Body {
			if err := emitStmt(code, wf, bst, false); err != nil {
				return err
			}
		}
		wf.Loops = wf.Loops[:len(wf.Loops)-1]
		code.WriteByte(0x0B) // end $cont
		wf.BlockDepth--

		code.WriteByte(0x20)
		writeULEB128(code, uint64(curSlot))
		code.WriteByte(0x42)
		writeSLEB128(code, 1)
		code.WriteByte(0x7C)
		code.WriteByte(0x21)
		writeULEB128(code, uint64(curSlot))
		code.WriteByte(0x0C)
		writeULEB128(code, uint64(wf.BlockDepth-topDepth))

		code.WriteByte(0x0B) // end loop
		wf.BlockDepth--
		code.WriteByte(0x0B) // end block
		wf.BlockDepth--
		return nil
	}

	curSlot := wf.allocTemp(wasmTypeI64)
	endSlot := wf.allocTemp(wasmTypeI64)
	startSlot := wf.allocTemp(wasmTypeI64)

	if len(st.Expr.Args) == 1 {
		code.WriteByte(0x42)
		writeSLEB128(code, 0)
		code.WriteByte(0x22) // local.tee startSlot
		writeULEB128(code, uint64(startSlot))
		code.WriteByte(0x21) // local.set curSlot
		writeULEB128(code, uint64(curSlot))
		if err := emitExpr(code, wf, st.Expr.Args[0]); err != nil {
			return err
		}
		code.WriteByte(0x21) // local.set endSlot
		writeULEB128(code, uint64(endSlot))
	} else {
		if err := emitExpr(code, wf, st.Expr.Args[0]); err != nil {
			return err
		}
		code.WriteByte(0x22) // local.tee startSlot
		writeULEB128(code, uint64(startSlot))
		code.WriteByte(0x21) // local.set curSlot
		writeULEB128(code, uint64(curSlot))
		if err := emitExpr(code, wf, st.Expr.Args[1]); err != nil {
			return err
		}
		code.WriteByte(0x21) // local.set endSlot
		writeULEB128(code, uint64(endSlot))
	}

	varSlot := wf.ensureLocal(st.Name, "i64")
	var idxSlot uint32
	if st.IndexName != "" {
		idxSlot = wf.ensureLocal(st.IndexName, "i64")
	}

	wf.BlockDepth++
	code.WriteByte(0x02) // block $break (void)
	code.WriteByte(0x40)
	breakDepth := wf.BlockDepth

	wf.BlockDepth++
	code.WriteByte(0x03) // loop $top (void)
	code.WriteByte(0x40)
	topDepth := wf.BlockDepth

	// Exit loop when cur >= end
	code.WriteByte(0x20)
	writeULEB128(code, uint64(curSlot))
	code.WriteByte(0x20)
	writeULEB128(code, uint64(endSlot))
	code.WriteByte(0x59) // i64.ge_s
	code.WriteByte(0x0D) // br_if $break
	writeULEB128(code, uint64(wf.BlockDepth-breakDepth))

	// Bind iteration value and optional index
	code.WriteByte(0x20)
	writeULEB128(code, uint64(curSlot))
	code.WriteByte(0x21)
	writeULEB128(code, uint64(varSlot))

	if st.IndexName != "" {
		code.WriteByte(0x20)
		writeULEB128(code, uint64(curSlot))
		code.WriteByte(0x20)
		writeULEB128(code, uint64(startSlot))
		code.WriteByte(0x7D) // i64.sub
		code.WriteByte(0x21)
		writeULEB128(code, uint64(idxSlot))
	}

	wf.BlockDepth++
	code.WriteByte(0x02) // block $cont (so continue skips to cur += 1)
	code.WriteByte(0x40)
	contDepth := wf.BlockDepth
	wf.Loops = append(wf.Loops, wasmLoopFrame{BreakDepth: breakDepth, ContinueDepth: contDepth})
	for _, bst := range st.Body {
		if err := emitStmt(code, wf, bst, false); err != nil {
			return err
		}
	}
	wf.Loops = wf.Loops[:len(wf.Loops)-1]
	code.WriteByte(0x0B) // end $cont
	wf.BlockDepth--

	// Increment cur += 1 and continue loop
	code.WriteByte(0x20)
	writeULEB128(code, uint64(curSlot))
	code.WriteByte(0x42)
	writeSLEB128(code, 1)
	code.WriteByte(0x7C) // i64.add
	code.WriteByte(0x21)
	writeULEB128(code, uint64(curSlot))
	code.WriteByte(0x0C) // br $top
	writeULEB128(code, uint64(wf.BlockDepth-topDepth))

	code.WriteByte(0x0B) // end loop
	wf.BlockDepth--
	code.WriteByte(0x0B) // end block
	wf.BlockDepth--
	return nil
}

func emitWhileStmt(code *bytes.Buffer, wf *wasmFunc, st ir.IRStmt) error {
	if st.Expr == nil {
		return errors.New("while loop missing condition")
	}
	wf.BlockDepth++
	code.WriteByte(0x02) // block $break
	code.WriteByte(0x40)
	breakDepth := wf.BlockDepth

	wf.BlockDepth++
	code.WriteByte(0x03) // loop $continue
	code.WriteByte(0x40)
	contDepth := wf.BlockDepth

	if err := emitExpr(code, wf, *st.Expr); err != nil {
		return err
	}
	code.WriteByte(0x42) // exit loop when cond == 0
	writeSLEB128(code, 0)
	code.WriteByte(0x51) // i64.eq
	code.WriteByte(0x0D)
	writeULEB128(code, uint64(wf.BlockDepth-breakDepth))

	wf.Loops = append(wf.Loops, wasmLoopFrame{BreakDepth: breakDepth, ContinueDepth: contDepth})
	for _, bst := range st.Body {
		if err := emitStmt(code, wf, bst, false); err != nil {
			return err
		}
	}
	wf.Loops = wf.Loops[:len(wf.Loops)-1]

	code.WriteByte(0x0C) // br $continue
	writeULEB128(code, uint64(wf.BlockDepth-contDepth))
	code.WriteByte(0x0B) // end loop
	wf.BlockDepth--
	code.WriteByte(0x0B) // end block
	wf.BlockDepth--
	return nil
}

func emitExprAsF64(code *bytes.Buffer, wf *wasmFunc, expr ir.IRExpr) error {
	if err := emitExpr(code, wf, expr); err != nil {
		return err
	}
	if inferExprKind(wf, expr) != "f64" {
		code.WriteByte(0xB9) // f64.convert_i64_s
	}
	return nil
}

func emitExpr(code *bytes.Buffer, wf *wasmFunc, expr ir.IRExpr) error {
	switch expr.Kind {
	case "lit":
		if expr.LitKind == "float" {
			var fv float64
			switch v := expr.Value.(type) {
			case float64:
				fv = v
			case int64:
				fv = float64(v)
			case int:
				fv = float64(v)
			}
			emitF64Const(code, fv)
			return nil
		}
		if expr.LitKind == "string" {
			s := fmt.Sprint(expr.Value)
			info, ok := wf.StringInterns[s]
			if !ok {
				return fmt.Errorf("uninterned string literal %q", s)
			}
			packed := int64((uint64(info.Offset) << 32) | uint64(info.Length))
			code.WriteByte(0x42) // i64.const
			writeSLEB128(code, packed)
			return nil
		}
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
		argKind := inferExprKind(wf, expr.Args[0])
		if err := emitExpr(code, wf, expr.Args[0]); err != nil {
			return err
		}
		switch expr.Name {
		case "!", "not":
			code.WriteByte(0x50) // i64.eqz
			code.WriteByte(0xAC) // i64.extend_i32_s
		case "-":
			if argKind == "f64" {
				code.WriteByte(0x9A) // f64.neg
			} else {
				tmpSlot := wf.allocTemp(wasmTypeI64)
				code.WriteByte(0x21)
				writeULEB128(code, uint64(tmpSlot))
				code.WriteByte(0x42)
				writeSLEB128(code, 0)
				code.WriteByte(0x20)
				writeULEB128(code, uint64(tmpSlot))
				code.WriteByte(0x7D) // i64.sub
			}
		}
		return nil

	case "binary":
		// Short-circuit logical operators before evaluating RHS.
		if expr.Name == "&&" || expr.Name == "and" {
			if err := emitExpr(code, wf, expr.Args[0]); err != nil {
				return err
			}
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
			code.WriteByte(0x52) // i64.ne -> i32
			wf.BlockDepth++
			code.WriteByte(0x04) // if (result i64)
			code.WriteByte(wasmTypeI64)
			if err := emitExpr(code, wf, expr.Args[1]); err != nil {
				return err
			}
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
			code.WriteByte(0x52) // i64.ne -> i32
			code.WriteByte(0xAC) // i64.extend_i32_s
			code.WriteByte(0x05) // else
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
			code.WriteByte(0x0B) // end
			wf.BlockDepth--
			return nil
		}
		if expr.Name == "||" || expr.Name == "or" {
			if err := emitExpr(code, wf, expr.Args[0]); err != nil {
				return err
			}
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
			code.WriteByte(0x52) // i64.ne -> i32
			wf.BlockDepth++
			code.WriteByte(0x04) // if (result i64)
			code.WriteByte(wasmTypeI64)
			code.WriteByte(0x42)
			writeSLEB128(code, 1)
			code.WriteByte(0x05) // else
			if err := emitExpr(code, wf, expr.Args[1]); err != nil {
				return err
			}
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
			code.WriteByte(0x52) // i64.ne -> i32
			code.WriteByte(0xAC)
			code.WriteByte(0x0B) // end
			wf.BlockDepth--
			return nil
		}

		lk := inferExprKind(wf, expr.Args[0])
		rk := inferExprKind(wf, expr.Args[1])

		// String concatenation and comparison
		if lk == "str" || rk == "str" {
			if err := emitExpr(code, wf, expr.Args[0]); err != nil {
				return err
			}
			if err := emitExpr(code, wf, expr.Args[1]); err != nil {
				return err
			}
			switch expr.Name {
			case "+":
				code.WriteByte(0x10)
				writeULEB128(code, uint64(wf.StrConcatIdx))
				return nil
			case "==":
				code.WriteByte(0x10)
				writeULEB128(code, uint64(wf.StrEqIdx))
				return nil
			case "!=":
				code.WriteByte(0x10)
				writeULEB128(code, uint64(wf.StrEqIdx))
				code.WriteByte(0x50) // i64.eqz
				code.WriteByte(0xAC) // i64.extend_i32_s
				return nil
			case "<", "<=", ">", ">=":
				code.WriteByte(0x10)
				writeULEB128(code, uint64(wf.StrCmpIdx))
				code.WriteByte(0x42)
				writeSLEB128(code, 0)
				switch expr.Name {
				case "<":
					code.WriteByte(0x53) // i64.lt_s
				case ">":
					code.WriteByte(0x55) // i64.gt_s
				case "<=":
					code.WriteByte(0x57) // i64.le_s
				case ">=":
					code.WriteByte(0x59) // i64.ge_s
				}
				code.WriteByte(0xAC)
				return nil
			default:
				return fmt.Errorf("unsupported wasm string binary operator %q", expr.Name)
			}
		}

		// Enum structural equality
		if strings.HasPrefix(lk, "enum:") && strings.HasPrefix(rk, "enum:") && (expr.Name == "==" || expr.Name == "!=") {
			return emitEnumBinaryEq(code, wf, expr.Name, lk, expr.Args[0], expr.Args[1])
		}

		// Floating point arithmetic and comparisons
		if lk == "f64" || rk == "f64" {
			if err := emitExprAsF64(code, wf, expr.Args[0]); err != nil {
				return err
			}
			if err := emitExprAsF64(code, wf, expr.Args[1]); err != nil {
				return err
			}
			switch expr.Name {
			case "+":
				code.WriteByte(0xA0) // f64.add
			case "-":
				code.WriteByte(0xA1) // f64.sub
			case "*":
				code.WriteByte(0xA2) // f64.mul
			case "/":
				code.WriteByte(0xA3) // f64.div
			case "==":
				code.WriteByte(0x61) // f64.eq
				code.WriteByte(0xAC) // i64.extend_i32_s
			case "!=":
				code.WriteByte(0x62) // f64.ne
				code.WriteByte(0xAC)
			case "<":
				code.WriteByte(0x63) // f64.lt
				code.WriteByte(0xAC)
			case ">":
				code.WriteByte(0x64) // f64.gt
				code.WriteByte(0xAC)
			case "<=":
				code.WriteByte(0x65) // f64.le
				code.WriteByte(0xAC)
			case ">=":
				code.WriteByte(0x66) // f64.ge
				code.WriteByte(0xAC)
			default:
				return fmt.Errorf("unsupported wasm f64 operator %q", expr.Name)
			}
			return nil
		}

		// Integer / Bool operations
		if err := emitExpr(code, wf, expr.Args[0]); err != nil {
			return err
		}
		if err := emitExpr(code, wf, expr.Args[1]); err != nil {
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
		default:
			return fmt.Errorf("unsupported wasm binary operator %q", expr.Name)
		}
		return nil

	case "list":
		n := len(expr.Args)
		allocBytes := int64(n) * 8
		if allocBytes == 0 {
			allocBytes = 8
		}
		dataSlot := wf.allocTemp(wasmTypeI64)
		code.WriteByte(0x42)
		writeSLEB128(code, allocBytes)
		code.WriteByte(0x10)
		writeULEB128(code, uint64(wf.AllocIdx))
		code.WriteByte(0x21)
		writeULEB128(code, uint64(dataSlot))
		for i, a := range expr.Args {
			code.WriteByte(0x20)
			writeULEB128(code, uint64(dataSlot))
			if i > 0 {
				code.WriteByte(0x42)
				writeSLEB128(code, int64(i*8))
				code.WriteByte(0x7C)
			}
			code.WriteByte(0xA7)
			if err := emitExpr(code, wf, a); err != nil {
				return err
			}
			if inferExprKind(wf, a) == "f64" {
				code.WriteByte(0xBD)
			}
			code.WriteByte(0x37) // i64.store
			code.WriteByte(0x03)
			code.WriteByte(0x00)
		}
		hdrSlot := wf.allocTemp(wasmTypeI64)
		code.WriteByte(0x42)
		writeSLEB128(code, 16)
		code.WriteByte(0x10)
		writeULEB128(code, uint64(wf.AllocIdx))
		code.WriteByte(0x22)
		writeULEB128(code, uint64(hdrSlot))
		code.WriteByte(0xA7)
		code.WriteByte(0x42)
		writeSLEB128(code, int64(n))
		code.WriteByte(0x37)
		code.WriteByte(0x03)
		code.WriteByte(0x00)

		code.WriteByte(0x20)
		writeULEB128(code, uint64(hdrSlot))
		code.WriteByte(0x42)
		writeSLEB128(code, 8)
		code.WriteByte(0x7C)
		code.WriteByte(0xA7)
		code.WriteByte(0x20)
		writeULEB128(code, uint64(dataSlot))
		code.WriteByte(0x37)
		code.WriteByte(0x03)
		code.WriteByte(0x00)

		code.WriteByte(0x20)
		writeULEB128(code, uint64(hdrSlot))
		return nil

	case "struct":
		ti, ok := wf.TypeByName[expr.Name]
		if !ok {
			return fmt.Errorf("wasm unknown struct %q", expr.Name)
		}
		sz := int64(len(ti.Fields)) * 8
		if sz == 0 {
			sz = 8
		}
		ptrSlot := wf.allocTemp(wasmTypeI64)
		code.WriteByte(0x42)
		writeSLEB128(code, sz)
		code.WriteByte(0x10)
		writeULEB128(code, uint64(wf.AllocIdx))
		code.WriteByte(0x21)
		writeULEB128(code, uint64(ptrSlot))

		fieldVal := make(map[string]ir.IRExpr, len(expr.Fields))
		for _, f := range expr.Fields {
			fieldVal[f.Name] = f.Value
		}
		for fi, f := range ti.Fields {
			fv, exists := fieldVal[f.Name]
			if !exists {
				continue
			}
			code.WriteByte(0x20)
			writeULEB128(code, uint64(ptrSlot))
			if fi > 0 {
				code.WriteByte(0x42)
				writeSLEB128(code, int64(fi*8))
				code.WriteByte(0x7C)
			}
			code.WriteByte(0xA7)
			if err := emitExpr(code, wf, fv); err != nil {
				return err
			}
			if inferExprKind(wf, fv) == "f64" {
				code.WriteByte(0xBD)
			}
			code.WriteByte(0x37)
			code.WriteByte(0x03)
			code.WriteByte(0x00)
		}
		code.WriteByte(0x20)
		writeULEB128(code, uint64(ptrSlot))
		return nil

	case "enum_unit":
		meta, ok := wf.VariantByQual[expr.Name]
		if !ok {
			return fmt.Errorf("wasm unknown enum variant %q", expr.Name)
		}
		ptrSlot := wf.allocTemp(wasmTypeI64)
		code.WriteByte(0x42)
		writeSLEB128(code, 8)
		code.WriteByte(0x10)
		writeULEB128(code, uint64(wf.AllocIdx))
		code.WriteByte(0x22)
		writeULEB128(code, uint64(ptrSlot))
		code.WriteByte(0xA7)
		code.WriteByte(0x42)
		writeSLEB128(code, meta.TagID)
		code.WriteByte(0x37)
		code.WriteByte(0x03)
		code.WriteByte(0x00)
		code.WriteByte(0x20)
		writeULEB128(code, uint64(ptrSlot))
		return nil

	case "field":
		tk := inferExprKind(wf, expr.Args[0])
		if !strings.HasPrefix(tk, "struct:") {
			return fmt.Errorf("wasm field read requires typed struct, got %q", tk)
		}
		ti, ok := wf.TypeByName[strings.TrimPrefix(tk, "struct:")]
		if !ok {
			return fmt.Errorf("wasm unknown struct %q", tk)
		}
		fieldIdx := -1
		fieldType := ""
		for fi, f := range ti.Fields {
			if f.Name == expr.Name {
				fieldIdx = fi
				fieldType = f.Type
				break
			}
		}
		if fieldIdx < 0 {
			return fmt.Errorf("struct %s has no field %q", ti.Name, expr.Name)
		}
		if err := emitExpr(code, wf, expr.Args[0]); err != nil {
			return err
		}
		if fieldIdx > 0 {
			code.WriteByte(0x42)
			writeSLEB128(code, int64(fieldIdx*8))
			code.WriteByte(0x7C)
		}
		code.WriteByte(0xA7)
		code.WriteByte(0x29)
		code.WriteByte(0x03)
		code.WriteByte(0x00)
		if fieldType == "Float" {
			code.WriteByte(0xBF)
		}
		return nil

	case "index":
		hdrSlot := wf.allocTemp(wasmTypeI64)
		idxSlot := wf.allocTemp(wasmTypeI64)
		if err := emitExpr(code, wf, expr.Args[0]); err != nil {
			return err
		}
		code.WriteByte(0x21)
		writeULEB128(code, uint64(hdrSlot))
		if err := emitExpr(code, wf, expr.Args[1]); err != nil {
			return err
		}
		code.WriteByte(0x21)
		writeULEB128(code, uint64(idxSlot))

		code.WriteByte(0x20)
		writeULEB128(code, uint64(idxSlot))
		code.WriteByte(0x42)
		writeSLEB128(code, 0)
		code.WriteByte(0x53) // lt_s
		code.WriteByte(0x20)
		writeULEB128(code, uint64(idxSlot))
		code.WriteByte(0x20)
		writeULEB128(code, uint64(hdrSlot))
		code.WriteByte(0xA7)
		code.WriteByte(0x29)
		code.WriteByte(0x03)
		code.WriteByte(0x00)
		code.WriteByte(0x59) // ge_s
		code.WriteByte(0x72) // i32.or
		code.WriteByte(0x04)
		code.WriteByte(0x40)
		code.WriteByte(0x00) // unreachable
		code.WriteByte(0x0B)

		code.WriteByte(0x20)
		writeULEB128(code, uint64(hdrSlot))
		code.WriteByte(0x42)
		writeSLEB128(code, 8)
		code.WriteByte(0x7C)
		code.WriteByte(0xA7)
		code.WriteByte(0x29)
		code.WriteByte(0x03)
		code.WriteByte(0x00)
		code.WriteByte(0x20)
		writeULEB128(code, uint64(idxSlot))
		code.WriteByte(0x42)
		writeSLEB128(code, 8)
		code.WriteByte(0x7E)
		code.WriteByte(0x7C)
		code.WriteByte(0xA7)
		code.WriteByte(0x29)
		code.WriteByte(0x03)
		code.WriteByte(0x00)
		if inferExprKind(wf, expr) == "f64" {
			code.WriteByte(0xBF)
		}
		return nil

	case "call":
		switch expr.Name {
		case "len", "str_len":
			if len(expr.Args) != 1 {
				return fmt.Errorf("wasm len expects 1 argument")
			}
			if err := emitExpr(code, wf, expr.Args[0]); err != nil {
				return err
			}
			if inferExprKind(wf, expr.Args[0]) == "str" {
				code.WriteByte(0x42) // i64.const 0xFFFFFFFF
				writeSLEB128(code, int64(0xFFFFFFFF))
				code.WriteByte(0x83) // i64.and
				return nil
			}
			code.WriteByte(0xA7) // i32.wrap_i64
			code.WriteByte(0x29) // i64.load(hdr+0)
			code.WriteByte(0x03)
			code.WriteByte(0x00)
			return nil
		case "push":
			if len(expr.Args) < 2 {
				return fmt.Errorf("wasm push expects (list, elem)")
			}
			if err := emitExpr(code, wf, expr.Args[0]); err != nil {
				return err
			}
			if err := emitExpr(code, wf, expr.Args[1]); err != nil {
				return err
			}
			if inferExprKind(wf, expr.Args[1]) == "f64" {
				code.WriteByte(0xBD)
			}
			code.WriteByte(0x10)
			writeULEB128(code, uint64(wf.ListPushIdx))
			return nil
		case "range":
			startSlot := wf.allocTemp(wasmTypeI64)
			endSlot := wf.allocTemp(wasmTypeI64)
			if len(expr.Args) == 1 {
				code.WriteByte(0x42)
				writeSLEB128(code, 0)
				code.WriteByte(0x21)
				writeULEB128(code, uint64(startSlot))
				if err := emitExpr(code, wf, expr.Args[0]); err != nil {
					return err
				}
				code.WriteByte(0x21)
				writeULEB128(code, uint64(endSlot))
			} else if len(expr.Args) >= 2 {
				if err := emitExpr(code, wf, expr.Args[0]); err != nil {
					return err
				}
				code.WriteByte(0x21)
				writeULEB128(code, uint64(startSlot))
				if err := emitExpr(code, wf, expr.Args[1]); err != nil {
					return err
				}
				code.WriteByte(0x21)
				writeULEB128(code, uint64(endSlot))
			}
			nSlot := wf.allocTemp(wasmTypeI64)
			dataSlot := wf.allocTemp(wasmTypeI64)
			idxSlot := wf.allocTemp(wasmTypeI64)

			// n = end - start; if n < 0 { n = 0 }
			code.WriteByte(0x20)
			writeULEB128(code, uint64(endSlot))
			code.WriteByte(0x20)
			writeULEB128(code, uint64(startSlot))
			code.WriteByte(0x7D)
			code.WriteByte(0x22)
			writeULEB128(code, uint64(nSlot))
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
			code.WriteByte(0x53) // lt_s
			code.WriteByte(0x04)
			code.WriteByte(0x40)
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
			code.WriteByte(0x21)
			writeULEB128(code, uint64(nSlot))
			code.WriteByte(0x0B)

			// dataPtr = __alloc(max(n*8, 8))
			code.WriteByte(0x20)
			writeULEB128(code, uint64(nSlot))
			code.WriteByte(0x42)
			writeSLEB128(code, 8)
			code.WriteByte(0x7E)
			code.WriteByte(0x10)
			writeULEB128(code, uint64(wf.AllocIdx))
			code.WriteByte(0x21)
			writeULEB128(code, uint64(dataSlot))

			code.WriteByte(0x42)
			writeSLEB128(code, 0)
			code.WriteByte(0x21)
			writeULEB128(code, uint64(idxSlot))
			code.WriteByte(0x02) // block
			code.WriteByte(0x40)
			code.WriteByte(0x03) // loop
			code.WriteByte(0x40)
			code.WriteByte(0x20)
			writeULEB128(code, uint64(idxSlot))
			code.WriteByte(0x20)
			writeULEB128(code, uint64(nSlot))
			code.WriteByte(0x59) // ge_s
			code.WriteByte(0x0D)
			writeULEB128(code, 1)

			code.WriteByte(0x20)
			writeULEB128(code, uint64(dataSlot))
			code.WriteByte(0x20)
			writeULEB128(code, uint64(idxSlot))
			code.WriteByte(0x42)
			writeSLEB128(code, 8)
			code.WriteByte(0x7E)
			code.WriteByte(0x7C)
			code.WriteByte(0xA7)
			code.WriteByte(0x20)
			writeULEB128(code, uint64(startSlot))
			code.WriteByte(0x20)
			writeULEB128(code, uint64(idxSlot))
			code.WriteByte(0x7C)
			code.WriteByte(0x37)
			code.WriteByte(0x03)
			code.WriteByte(0x00)

			code.WriteByte(0x20)
			writeULEB128(code, uint64(idxSlot))
			code.WriteByte(0x42)
			writeSLEB128(code, 1)
			code.WriteByte(0x7C)
			code.WriteByte(0x21)
			writeULEB128(code, uint64(idxSlot))
			code.WriteByte(0x0C)
			writeULEB128(code, 0)
			code.WriteByte(0x0B)
			code.WriteByte(0x0B)

			hdrSlot := wf.allocTemp(wasmTypeI64)
			code.WriteByte(0x42)
			writeSLEB128(code, 16)
			code.WriteByte(0x10)
			writeULEB128(code, uint64(wf.AllocIdx))
			code.WriteByte(0x22)
			writeULEB128(code, uint64(hdrSlot))
			code.WriteByte(0xA7)
			code.WriteByte(0x20)
			writeULEB128(code, uint64(nSlot))
			code.WriteByte(0x37)
			code.WriteByte(0x03)
			code.WriteByte(0x00)
			code.WriteByte(0x20)
			writeULEB128(code, uint64(hdrSlot))
			code.WriteByte(0x42)
			writeSLEB128(code, 8)
			code.WriteByte(0x7C)
			code.WriteByte(0xA7)
			code.WriteByte(0x20)
			writeULEB128(code, uint64(dataSlot))
			code.WriteByte(0x37)
			code.WriteByte(0x03)
			code.WriteByte(0x00)
			code.WriteByte(0x20)
			writeULEB128(code, uint64(hdrSlot))
			return nil
		case "str", "to_str":
			if len(expr.Args) != 1 {
				return fmt.Errorf("wasm str expects 1 argument")
			}
			ak := inferExprKind(wf, expr.Args[0])
			if err := emitExpr(code, wf, expr.Args[0]); err != nil {
				return err
			}
			switch ak {
			case "str", "to_str":
				return nil
			case "bool":
				tInfo := wf.StringInterns["true"]
				fInfo := wf.StringInterns["false"]
				tPack := int64((uint64(tInfo.Offset) << 32) | uint64(tInfo.Length))
				fPack := int64((uint64(fInfo.Offset) << 32) | uint64(fInfo.Length))
				code.WriteByte(0x42)
				writeSLEB128(code, 0)
				code.WriteByte(0x52) // ne 0
				code.WriteByte(0x04)
				code.WriteByte(wasmTypeI64)
				code.WriteByte(0x42)
				writeSLEB128(code, tPack)
				code.WriteByte(0x05)
				code.WriteByte(0x42)
				writeSLEB128(code, fPack)
				code.WriteByte(0x0B)
				return nil
			default:
				code.WriteByte(0x10)
				writeULEB128(code, uint64(wf.IntToStrIdx))
				return nil
			}
		case "float":
			if len(expr.Args) != 1 {
				return fmt.Errorf("float(...) expects 1 argument")
			}
			return emitExprAsF64(code, wf, expr.Args[0])
		case "int":
			if len(expr.Args) != 1 {
				return fmt.Errorf("int(...) expects 1 argument")
			}
			if err := emitExpr(code, wf, expr.Args[0]); err != nil {
				return err
			}
			if inferExprKind(wf, expr.Args[0]) == "f64" {
				code.WriteByte(0xB0) // i64.trunc_f64_s
			}
			return nil
		case "contains", "contains_str":
			if len(expr.Args) < 2 {
				return fmt.Errorf("wasm contains expects 2 arguments")
			}
			ak0 := inferExprKind(wf, expr.Args[0])
			ak1 := inferExprKind(wf, expr.Args[1])
			if err := emitExpr(code, wf, expr.Args[0]); err != nil {
				return err
			}
			if err := emitExpr(code, wf, expr.Args[1]); err != nil {
				return err
			}
			code.WriteByte(0x10)
			if ak0 == "str" {
				writeULEB128(code, uint64(wf.StrContainsIdx))
			} else if ak1 == "str" {
				writeULEB128(code, uint64(wf.ListContainsStrIdx))
			} else {
				writeULEB128(code, uint64(wf.ListContainsI64Idx))
			}
			return nil
		case "starts_with":
			if len(expr.Args) < 2 {
				return fmt.Errorf("wasm starts_with expects 2 arguments")
			}
			if err := emitExpr(code, wf, expr.Args[0]); err != nil {
				return err
			}
			if err := emitExpr(code, wf, expr.Args[1]); err != nil {
				return err
			}
			code.WriteByte(0x10)
			writeULEB128(code, uint64(wf.StrStartsWithIdx))
			return nil
		case "ends_with":
			if len(expr.Args) < 2 {
				return fmt.Errorf("wasm ends_with expects 2 arguments")
			}
			if err := emitExpr(code, wf, expr.Args[0]); err != nil {
				return err
			}
			if err := emitExpr(code, wf, expr.Args[1]); err != nil {
				return err
			}
			code.WriteByte(0x10)
			writeULEB128(code, uint64(wf.StrEndsWithIdx))
			return nil
		case "slice":
			if len(expr.Args) < 3 {
				return fmt.Errorf("wasm slice expects 3 arguments")
			}
			ak0 := inferExprKind(wf, expr.Args[0])
			for _, a := range expr.Args[:3] {
				if err := emitExpr(code, wf, a); err != nil {
					return err
				}
			}
			code.WriteByte(0x10)
			if ak0 == "list" || strings.HasPrefix(ak0, "list:") {
				writeULEB128(code, uint64(wf.ListSliceIdx))
			} else {
				writeULEB128(code, uint64(wf.StrSliceIdx))
			}
			return nil
		case "concat":
			if len(expr.Args) < 2 {
				if len(expr.Args) == 1 {
					return emitExpr(code, wf, expr.Args[0])
				}
				return fmt.Errorf("wasm concat expects 2 arguments")
			}
			ak0 := inferExprKind(wf, expr.Args[0])
			if err := emitExpr(code, wf, expr.Args[0]); err != nil {
				return err
			}
			if err := emitExpr(code, wf, expr.Args[1]); err != nil {
				return err
			}
			code.WriteByte(0x10)
			if ak0 == "str" || inferExprKind(wf, expr.Args[1]) == "str" {
				writeULEB128(code, uint64(wf.StrConcatIdx))
			} else {
				writeULEB128(code, uint64(wf.ListConcatIdx))
			}
			return nil
		case "sum":
			if len(expr.Args) != 1 {
				return fmt.Errorf("wasm sum expects 1 argument")
			}
			if err := emitExpr(code, wf, expr.Args[0]); err != nil {
				return err
			}
			code.WriteByte(0x10)
			writeULEB128(code, uint64(wf.ListSumIdx))
			return nil
		case "min":
			if len(expr.Args) != 1 {
				return fmt.Errorf("wasm min expects 1 argument")
			}
			if err := emitExpr(code, wf, expr.Args[0]); err != nil {
				return err
			}
			code.WriteByte(0x10)
			writeULEB128(code, uint64(wf.ListMinIdx))
			return nil
		case "max":
			if len(expr.Args) != 1 {
				return fmt.Errorf("wasm max expects 1 argument")
			}
			if err := emitExpr(code, wf, expr.Args[0]); err != nil {
				return err
			}
			code.WriteByte(0x10)
			writeULEB128(code, uint64(wf.ListMaxIdx))
			return nil
		case "reverse":
			if len(expr.Args) != 1 {
				return fmt.Errorf("wasm reverse expects 1 argument")
			}
			if err := emitExpr(code, wf, expr.Args[0]); err != nil {
				return err
			}
			code.WriteByte(0x10)
			writeULEB128(code, uint64(wf.ListReverseIdx))
			return nil
		}

		if meta, isEnum := wf.VariantByQual[expr.Name]; isEnum {
			ptrSlot := wf.allocTemp(wasmTypeI64)
			code.WriteByte(0x42)
			writeSLEB128(code, int64((1+len(expr.Args))*8))
			code.WriteByte(0x10)
			writeULEB128(code, uint64(wf.AllocIdx))
			code.WriteByte(0x22)
			writeULEB128(code, uint64(ptrSlot))
			code.WriteByte(0xA7)
			code.WriteByte(0x42)
			writeSLEB128(code, meta.TagID)
			code.WriteByte(0x37)
			code.WriteByte(0x03)
			code.WriteByte(0x00)
			for ai, a := range expr.Args {
				code.WriteByte(0x20)
				writeULEB128(code, uint64(ptrSlot))
				code.WriteByte(0x42)
				writeSLEB128(code, int64((1+ai)*8))
				code.WriteByte(0x7C)
				code.WriteByte(0xA7)
				if err := emitExpr(code, wf, a); err != nil {
					return err
				}
				if inferExprKind(wf, a) == "f64" {
					code.WriteByte(0xBD)
				}
				code.WriteByte(0x37)
				code.WriteByte(0x03)
				code.WriteByte(0x00)
			}
			code.WriteByte(0x20)
			writeULEB128(code, uint64(ptrSlot))
			return nil
		}

		targetIdx, ok := wf.FuncIndex[expr.Name]
		if !ok {
			return fmt.Errorf("wasm cannot call unsupported function %q", expr.Name)
		}
		for _, a := range expr.Args {
			if err := emitExpr(code, wf, a); err != nil {
				return err
			}
		}
		code.WriteByte(0x10) // call
		writeULEB128(code, uint64(targetIdx))
		return nil

	case "try":
		if len(expr.Args) == 0 {
			return errors.New("wasm try requires target expression")
		}
		okKind := inferExprKind(wf, expr)
		resType := byte(wasmTypeI64)
		if okKind == "f64" {
			resType = wasmTypeF64
		}
		ptrSlot := wf.allocTemp(wasmTypeI64)
		if err := emitExpr(code, wf, expr.Args[0]); err != nil {
			return err
		}
		code.WriteByte(0x22)
		writeULEB128(code, uint64(ptrSlot))
		code.WriteByte(0xA7)
		code.WriteByte(0x29) // tagID = i64.load(ptr)
		code.WriteByte(0x03)
		code.WriteByte(0x00)
		code.WriteByte(0x50) // i64.eqz -> 1 if tagID == 0 (Ok/Some)
		code.WriteByte(0x04)
		code.WriteByte(resType)
		code.WriteByte(0x20)
		writeULEB128(code, uint64(ptrSlot))
		code.WriteByte(0x42)
		writeSLEB128(code, 8)
		code.WriteByte(0x7C)
		code.WriteByte(0xA7)
		code.WriteByte(0x29) // payload = i64.load(ptr + 8)
		code.WriteByte(0x03)
		code.WriteByte(0x00)
		if okKind == "f64" {
			code.WriteByte(0xBF) // f64.reinterpret_i64
		}
		code.WriteByte(0x05) // else short-circuit return
		code.WriteByte(0x20)
		writeULEB128(code, uint64(ptrSlot))
		code.WriteByte(0x0F) // return
		if resType == wasmTypeF64 {
			emitF64Const(code, 0)
		} else {
			code.WriteByte(0x42) // unreachable fallback value for validator
			writeSLEB128(code, 0)
		}
		code.WriteByte(0x0B)
		return nil

	case "match":
		return emitMatchExpr(code, wf, expr)

	case "if":
		if err := emitExpr(code, wf, *expr.Cond); err != nil {
			return err
		}
		code.WriteByte(0x42) // i64.const 0
		writeSLEB128(code, 0)
		code.WriteByte(0x52) // i64.ne -> i32 condition

		resKind := inferExprKind(wf, expr)
		resType := wasmTypeI64
		if resKind == "f64" {
			resType = wasmTypeF64
		}
		wf.BlockDepth++
		code.WriteByte(0x04) // if
		code.WriteByte(resType)
		for i, st := range expr.Then {
			if err := emitStmt(code, wf, st, i == len(expr.Then)-1); err != nil {
				return err
			}
		}
		code.WriteByte(0x05) // else
		if len(expr.Else) == 0 {
			if resType == wasmTypeF64 {
				emitF64Const(code, 0)
			} else {
				code.WriteByte(0x42)
				writeSLEB128(code, 0)
			}
		} else {
			for i, st := range expr.Else {
				if err := emitStmt(code, wf, st, i == len(expr.Else)-1); err != nil {
					return err
				}
			}
		}
		code.WriteByte(0x0B) // end
		wf.BlockDepth--
		return nil

	default:
		return fmt.Errorf("unsupported wasm expression kind %q", expr.Kind)
	}
}

func emitF64Const(out *bytes.Buffer, v float64) {
	out.WriteByte(0x44)
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], math.Float64bits(v))
	out.Write(buf[:])
}

func emitEnumBinaryEq(code *bytes.Buffer, wf *wasmFunc, op, lk string, left, right ir.IRExpr) error {
	pA := wf.allocTemp(wasmTypeI64)
	pB := wf.allocTemp(wasmTypeI64)
	tagSlot := wf.allocTemp(wasmTypeI64)
	resSlot := wf.allocTemp(wasmTypeI64)

	if err := emitExpr(code, wf, left); err != nil {
		return err
	}
	code.WriteByte(0x21)
	writeULEB128(code, uint64(pA))
	if err := emitExpr(code, wf, right); err != nil {
		return err
	}
	code.WriteByte(0x21)
	writeULEB128(code, uint64(pB))

	// res = 0
	code.WriteByte(0x42)
	writeSLEB128(code, 0)
	code.WriteByte(0x21)
	writeULEB128(code, uint64(resSlot))

	wf.BlockDepth++
	code.WriteByte(0x02) // block $done
	code.WriteByte(0x40)
	doneDepth := wf.BlockDepth

	// Fast pointer equality
	code.WriteByte(0x20)
	writeULEB128(code, uint64(pA))
	code.WriteByte(0x20)
	writeULEB128(code, uint64(pB))
	code.WriteByte(0x51) // i64.eq
	wf.BlockDepth++
	code.WriteByte(0x04)
	code.WriteByte(0x40)
	code.WriteByte(0x42)
	writeSLEB128(code, 1)
	code.WriteByte(0x21)
	writeULEB128(code, uint64(resSlot))
	code.WriteByte(0x0C) // br $done
	writeULEB128(code, uint64(wf.BlockDepth-doneDepth))
	code.WriteByte(0x0B)
	wf.BlockDepth--

	// Load tags; if tagA != tagB -> done with res=0
	code.WriteByte(0x20)
	writeULEB128(code, uint64(pA))
	code.WriteByte(0xA7)
	code.WriteByte(0x29)
	code.WriteByte(0x03)
	code.WriteByte(0x00)
	code.WriteByte(0x22)
	writeULEB128(code, uint64(tagSlot))

	code.WriteByte(0x20)
	writeULEB128(code, uint64(pB))
	code.WriteByte(0xA7)
	code.WriteByte(0x29)
	code.WriteByte(0x03)
	code.WriteByte(0x00)
	code.WriteByte(0x52) // i64.ne
	code.WriteByte(0x0D) // br_if $done (res=0)
	writeULEB128(code, uint64(wf.BlockDepth-doneDepth))

	ename := enumNameOfKind(lk)
	ed, hasEnum := wf.EnumByName[ename]
	if !hasEnum {
		code.WriteByte(0x42)
		writeSLEB128(code, 1)
		code.WriteByte(0x21)
		writeULEB128(code, uint64(resSlot))
		code.WriteByte(0x0C)
		writeULEB128(code, uint64(wf.BlockDepth-doneDepth))
	} else {
		for ti, v := range ed.Variants {
			code.WriteByte(0x20)
			writeULEB128(code, uint64(tagSlot))
			code.WriteByte(0x42)
			writeSLEB128(code, int64(ti))
			code.WriteByte(0x51) // tag == ti
			wf.BlockDepth++
			code.WriteByte(0x04)
			code.WriteByte(0x40)
			for fi, ft := range v.Fields {
				fldKind := semanticKindOf(ft, wf.TypeByName, wf.EnumByName)
				if fldKind == "i64" && fi == 0 && ft != "Int" && ft != "Duration" && ft != "Cost" {
					if inner := enumInnerKind(lk); inner != "" {
						fldKind = inner
					}
				}
				// Load field fi from pA
				code.WriteByte(0x20)
				writeULEB128(code, uint64(pA))
				code.WriteByte(0x42)
				writeSLEB128(code, int64((1+fi)*8))
				code.WriteByte(0x7C)
				code.WriteByte(0xA7)
				code.WriteByte(0x29)
				code.WriteByte(0x03)
				code.WriteByte(0x00)
				if fldKind == "f64" {
					code.WriteByte(0xBF)
				}
				// Load field fi from pB
				code.WriteByte(0x20)
				writeULEB128(code, uint64(pB))
				code.WriteByte(0x42)
				writeSLEB128(code, int64((1+fi)*8))
				code.WriteByte(0x7C)
				code.WriteByte(0xA7)
				code.WriteByte(0x29)
				code.WriteByte(0x03)
				code.WriteByte(0x00)
				if fldKind == "f64" {
					code.WriteByte(0xBF)
					code.WriteByte(0x62) // f64.ne
				} else if fldKind == "str" {
					code.WriteByte(0x10)
					writeULEB128(code, uint64(wf.StrEqIdx))
					code.WriteByte(0x50) // i64.eqz
				} else {
					code.WriteByte(0x52) // i64.ne
				}
				code.WriteByte(0x0D) // br_if $done (mismatch -> res=0)
				writeULEB128(code, uint64(wf.BlockDepth-doneDepth))
			}
			code.WriteByte(0x42)
			writeSLEB128(code, 1)
			code.WriteByte(0x21)
			writeULEB128(code, uint64(resSlot))
			code.WriteByte(0x0C) // br $done
			writeULEB128(code, uint64(wf.BlockDepth-doneDepth))
			code.WriteByte(0x0B)
			wf.BlockDepth--
		}
	}

	code.WriteByte(0x0B) // end $done
	wf.BlockDepth--

	code.WriteByte(0x20)
	writeULEB128(code, uint64(resSlot))
	if op == "!=" {
		code.WriteByte(0x50) // i64.eqz
		code.WriteByte(0xAC) // i64.extend_i32_s
	}
	return nil
}

// emitStrConcatHelper emits __str_concat(a: i64, b: i64) -> i64
// Fat pointer format: (ptr << 32) | len
// Locals: 0=a, 1=b, 2=aptr, 3=alen, 4=bptr, 5=blen, 6=dst, 7=i, 8=newHeap
func emitStrConcatHelper() []byte {
	var code bytes.Buffer

	// aptr = a >> 32
	code.WriteByte(0x20)
	writeULEB128(&code, 0)
	code.WriteByte(0x42)
	writeSLEB128(&code, 32)
	code.WriteByte(0x88) // i64.shr_u
	code.WriteByte(0x21)
	writeULEB128(&code, 2)

	// alen = a & 0xFFFFFFFF
	code.WriteByte(0x20)
	writeULEB128(&code, 0)
	code.WriteByte(0x42)
	writeSLEB128(&code, int64(0xFFFFFFFF))
	code.WriteByte(0x83) // i64.and
	code.WriteByte(0x21)
	writeULEB128(&code, 3)

	// bptr = b >> 32
	code.WriteByte(0x20)
	writeULEB128(&code, 1)
	code.WriteByte(0x42)
	writeSLEB128(&code, 32)
	code.WriteByte(0x88) // i64.shr_u
	code.WriteByte(0x21)
	writeULEB128(&code, 4)

	// blen = b & 0xFFFFFFFF
	code.WriteByte(0x20)
	writeULEB128(&code, 1)
	code.WriteByte(0x42)
	writeSLEB128(&code, int64(0xFFFFFFFF))
	code.WriteByte(0x83) // i64.and
	code.WriteByte(0x21)
	writeULEB128(&code, 5)

	// dst = global.get $heap (0)
	code.WriteByte(0x23)
	writeULEB128(&code, 0)
	code.WriteByte(0x21)
	writeULEB128(&code, 6)

	// newHeap = (dst + alen + blen + 7) & -8
	code.WriteByte(0x20)
	writeULEB128(&code, 6)
	code.WriteByte(0x20)
	writeULEB128(&code, 3)
	code.WriteByte(0x7C)
	code.WriteByte(0x20)
	writeULEB128(&code, 5)
	code.WriteByte(0x7C)
	code.WriteByte(0x42)
	writeSLEB128(&code, 7)
	code.WriteByte(0x7C)
	code.WriteByte(0x42)
	writeSLEB128(&code, -8)
	code.WriteByte(0x83)
	code.WriteByte(0x22) // local.tee 8 (newHeap)
	writeULEB128(&code, 8)
	code.WriteByte(0x24) // global.set 0
	writeULEB128(&code, 0)

	// Grow memory if newHeap > (memory.size << 16)
	code.WriteByte(0x20)
	writeULEB128(&code, 8)
	code.WriteByte(0x3F) // memory.size
	code.WriteByte(0x00)
	code.WriteByte(0xAD) // i64.extend_i32_u
	code.WriteByte(0x42)
	writeSLEB128(&code, 16)
	code.WriteByte(0x86) // i64.shl
	code.WriteByte(0x55) // i64.gt_s
	code.WriteByte(0x04) // if void
	code.WriteByte(0x40)
	code.WriteByte(0x41) // i32.const 4 (grow by 4 pages)
	writeSLEB128(&code, 4)
	code.WriteByte(0x40) // memory.grow
	code.WriteByte(0x00)
	code.WriteByte(0x1A) // drop
	code.WriteByte(0x0B) // end if

	// Copy loop 1: a bytes -> dst
	code.WriteByte(0x42)
	writeSLEB128(&code, 0)
	code.WriteByte(0x21)
	writeULEB128(&code, 7)
	code.WriteByte(0x02) // block
	code.WriteByte(0x40)
	code.WriteByte(0x03) // loop
	code.WriteByte(0x40)
	code.WriteByte(0x20)
	writeULEB128(&code, 7)
	code.WriteByte(0x20)
	writeULEB128(&code, 3)
	code.WriteByte(0x59) // i64.ge_s
	code.WriteByte(0x0D) // br_if 1
	writeULEB128(&code, 1)
	// dst + i -> addr i32
	code.WriteByte(0x20)
	writeULEB128(&code, 6)
	code.WriteByte(0x20)
	writeULEB128(&code, 7)
	code.WriteByte(0x7C)
	code.WriteByte(0xA7) // i32.wrap_i64
	// load8_u(aptr + i)
	code.WriteByte(0x20)
	writeULEB128(&code, 2)
	code.WriteByte(0x20)
	writeULEB128(&code, 7)
	code.WriteByte(0x7C)
	code.WriteByte(0xA7) // i32.wrap_i64
	code.WriteByte(0x2D) // i32.load8_u
	code.WriteByte(0x00)
	code.WriteByte(0x00)
	code.WriteByte(0x3A) // i32.store8
	code.WriteByte(0x00)
	code.WriteByte(0x00)
	// i++
	code.WriteByte(0x20)
	writeULEB128(&code, 7)
	code.WriteByte(0x42)
	writeSLEB128(&code, 1)
	code.WriteByte(0x7C)
	code.WriteByte(0x21)
	writeULEB128(&code, 7)
	code.WriteByte(0x0C) // br 0
	writeULEB128(&code, 0)
	code.WriteByte(0x0B) // end loop
	code.WriteByte(0x0B) // end block

	// Copy loop 2: b bytes -> dst + alen
	code.WriteByte(0x42)
	writeSLEB128(&code, 0)
	code.WriteByte(0x21)
	writeULEB128(&code, 7)
	code.WriteByte(0x02) // block
	code.WriteByte(0x40)
	code.WriteByte(0x03) // loop
	code.WriteByte(0x40)
	code.WriteByte(0x20)
	writeULEB128(&code, 7)
	code.WriteByte(0x20)
	writeULEB128(&code, 5)
	code.WriteByte(0x59) // i64.ge_s
	code.WriteByte(0x0D) // br_if 1
	writeULEB128(&code, 1)
	// dst + alen + i -> addr i32
	code.WriteByte(0x20)
	writeULEB128(&code, 6)
	code.WriteByte(0x20)
	writeULEB128(&code, 3)
	code.WriteByte(0x7C)
	code.WriteByte(0x20)
	writeULEB128(&code, 7)
	code.WriteByte(0x7C)
	code.WriteByte(0xA7)
	// load8_u(bptr + i)
	code.WriteByte(0x20)
	writeULEB128(&code, 4)
	code.WriteByte(0x20)
	writeULEB128(&code, 7)
	code.WriteByte(0x7C)
	code.WriteByte(0xA7)
	code.WriteByte(0x2D)
	code.WriteByte(0x00)
	code.WriteByte(0x00)
	code.WriteByte(0x3A)
	code.WriteByte(0x00)
	code.WriteByte(0x00)
	// i++
	code.WriteByte(0x20)
	writeULEB128(&code, 7)
	code.WriteByte(0x42)
	writeSLEB128(&code, 1)
	code.WriteByte(0x7C)
	code.WriteByte(0x21)
	writeULEB128(&code, 7)
	code.WriteByte(0x0C)
	writeULEB128(&code, 0)
	code.WriteByte(0x0B)
	code.WriteByte(0x0B)

	// Return (dst << 32) | (alen + blen)
	code.WriteByte(0x20)
	writeULEB128(&code, 6)
	code.WriteByte(0x42)
	writeSLEB128(&code, 32)
	code.WriteByte(0x86) // i64.shl
	code.WriteByte(0x20)
	writeULEB128(&code, 3)
	code.WriteByte(0x20)
	writeULEB128(&code, 5)
	code.WriteByte(0x7C)
	code.WriteByte(0x84) // i64.or
	code.WriteByte(0x0B) // end

	var full bytes.Buffer
	writeULEB128(&full, 1)
	writeULEB128(&full, 7) // 7 extra i64 locals (slots 2..8)
	full.WriteByte(wasmTypeI64)
	full.Write(code.Bytes())
	return full.Bytes()
}

// emitStrEqHelper emits __str_eq(a: i64, b: i64) -> i64
// Locals: 0=a, 1=b, 2=aptr, 3=bptr, 4=len, 5=i
func emitStrEqHelper() []byte {
	var code bytes.Buffer

	// Fast identical fat pointer check
	code.WriteByte(0x20)
	writeULEB128(&code, 0)
	code.WriteByte(0x20)
	writeULEB128(&code, 1)
	code.WriteByte(0x51) // i64.eq
	code.WriteByte(0x04) // if void
	code.WriteByte(0x40)
	code.WriteByte(0x42)
	writeSLEB128(&code, 1)
	code.WriteByte(0x0F) // return
	code.WriteByte(0x0B) // end

	// alen != blen -> 0
	code.WriteByte(0x20)
	writeULEB128(&code, 0)
	code.WriteByte(0x42)
	writeSLEB128(&code, int64(0xFFFFFFFF))
	code.WriteByte(0x83)
	code.WriteByte(0x22) // tee 4 (len)
	writeULEB128(&code, 4)
	code.WriteByte(0x20)
	writeULEB128(&code, 1)
	code.WriteByte(0x42)
	writeSLEB128(&code, int64(0xFFFFFFFF))
	code.WriteByte(0x83)
	code.WriteByte(0x52) // i64.ne
	code.WriteByte(0x04) // if void
	code.WriteByte(0x40)
	code.WriteByte(0x42)
	writeSLEB128(&code, 0)
	code.WriteByte(0x0F) // return
	code.WriteByte(0x0B)

	// aptr = a >> 32, bptr = b >> 32, i = 0
	code.WriteByte(0x20)
	writeULEB128(&code, 0)
	code.WriteByte(0x42)
	writeSLEB128(&code, 32)
	code.WriteByte(0x88)
	code.WriteByte(0x21)
	writeULEB128(&code, 2)

	code.WriteByte(0x20)
	writeULEB128(&code, 1)
	code.WriteByte(0x42)
	writeSLEB128(&code, 32)
	code.WriteByte(0x88)
	code.WriteByte(0x21)
	writeULEB128(&code, 3)

	code.WriteByte(0x42)
	writeSLEB128(&code, 0)
	code.WriteByte(0x21)
	writeULEB128(&code, 5)

	code.WriteByte(0x02) // block
	code.WriteByte(0x40)
	code.WriteByte(0x03) // loop
	code.WriteByte(0x40)
	code.WriteByte(0x20)
	writeULEB128(&code, 5)
	code.WriteByte(0x20)
	writeULEB128(&code, 4)
	code.WriteByte(0x59) // i64.ge_s
	code.WriteByte(0x0D) // br_if 1
	writeULEB128(&code, 1)

	code.WriteByte(0x20)
	writeULEB128(&code, 2)
	code.WriteByte(0x20)
	writeULEB128(&code, 5)
	code.WriteByte(0x7C)
	code.WriteByte(0xA7)
	code.WriteByte(0x2D)
	code.WriteByte(0x00)
	code.WriteByte(0x00)

	code.WriteByte(0x20)
	writeULEB128(&code, 3)
	code.WriteByte(0x20)
	writeULEB128(&code, 5)
	code.WriteByte(0x7C)
	code.WriteByte(0xA7)
	code.WriteByte(0x2D)
	code.WriteByte(0x00)
	code.WriteByte(0x00)

	code.WriteByte(0x47) // i32.ne
	code.WriteByte(0x04) // if void
	code.WriteByte(0x40)
	code.WriteByte(0x42)
	writeSLEB128(&code, 0)
	code.WriteByte(0x0F) // return
	code.WriteByte(0x0B)

	code.WriteByte(0x20)
	writeULEB128(&code, 5)
	code.WriteByte(0x42)
	writeSLEB128(&code, 1)
	code.WriteByte(0x7C)
	code.WriteByte(0x21)
	writeULEB128(&code, 5)
	code.WriteByte(0x0C) // br 0
	writeULEB128(&code, 0)
	code.WriteByte(0x0B)
	code.WriteByte(0x0B)

	code.WriteByte(0x42)
	writeSLEB128(&code, 1)
	code.WriteByte(0x0B)

	var full bytes.Buffer
	writeULEB128(&full, 1)
	writeULEB128(&full, 4) // 4 extra i64 locals (slots 2..5)
	full.WriteByte(wasmTypeI64)
	full.Write(code.Bytes())
	return full.Bytes()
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
