package wasm

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"github.com/DyadicOrg/dyadic-lang/internal/ir"
)

// emitAllocHelper emits __alloc(size: i64) -> i64
// Locals: 0=size, 1=ptr, 2=newHeap
func emitAllocHelper() []byte {
	var code bytes.Buffer

	// ptr = global.get 0 ($heap)
	code.WriteByte(0x23)
	writeULEB128(&code, 0)
	code.WriteByte(0x21)
	writeULEB128(&code, 1)

	// aligned = (size + 7) & -8; newHeap = ptr + max(aligned, 8)
	code.WriteByte(0x20)
	writeULEB128(&code, 1)
	code.WriteByte(0x20)
	writeULEB128(&code, 0)
	code.WriteByte(0x42)
	writeSLEB128(&code, 7)
	code.WriteByte(0x7C)
	code.WriteByte(0x42)
	writeSLEB128(&code, -8)
	code.WriteByte(0x83)
	code.WriteByte(0x7C)
	code.WriteByte(0x22) // local.tee 2 (newHeap)
	writeULEB128(&code, 2)
	code.WriteByte(0x24) // global.set 0
	writeULEB128(&code, 0)

	// Ensure size >= 8 check won't zero-advance by advancing 8 if newHeap == ptr
	code.WriteByte(0x20)
	writeULEB128(&code, 2)
	code.WriteByte(0x20)
	writeULEB128(&code, 1)
	code.WriteByte(0x51) // eq
	code.WriteByte(0x04)
	code.WriteByte(0x40)
	code.WriteByte(0x20)
	writeULEB128(&code, 2)
	code.WriteByte(0x42)
	writeSLEB128(&code, 8)
	code.WriteByte(0x7C)
	code.WriteByte(0x22)
	writeULEB128(&code, 2)
	code.WriteByte(0x24)
	writeULEB128(&code, 0)
	code.WriteByte(0x0B)

	// Grow memory if newHeap > (memory.size << 16)
	code.WriteByte(0x20)
	writeULEB128(&code, 2)
	code.WriteByte(0x3F) // memory.size
	code.WriteByte(0x00)
	code.WriteByte(0xAD) // i64.extend_i32_u
	code.WriteByte(0x42)
	writeSLEB128(&code, 16)
	code.WriteByte(0x86) // i64.shl
	code.WriteByte(0x55) // i64.gt_s
	code.WriteByte(0x04)
	code.WriteByte(0x40)
	code.WriteByte(0x41) // grow 4 pages
	writeSLEB128(&code, 4)
	code.WriteByte(0x40)
	code.WriteByte(0x00)
	code.WriteByte(0x1A)
	code.WriteByte(0x0B)

	// return ptr
	code.WriteByte(0x20)
	writeULEB128(&code, 1)
	code.WriteByte(0x0B)

	var full bytes.Buffer
	writeULEB128(&full, 1)
	writeULEB128(&full, 2) // 2 extra i64 locals (1, 2)
	full.WriteByte(wasmTypeI64)
	full.Write(code.Bytes())
	return full.Bytes()
}

// emitIntToStrHelper emits __int_to_str(n: i64) -> i64 fat ptr (ptr << 32 | len)
// Uses allocIdx to allocate a 32-byte scratch buffer and writes ASCII digits right-to-left.
// Locals: 0=n, 1=buf, 2=pos, 3=neg, 4=digit, 5=remLen
func emitIntToStrHelper(allocIdx uint32) []byte {
	var code bytes.Buffer

	// buf = __alloc(32)
	code.WriteByte(0x42)
	writeSLEB128(&code, 32)
	code.WriteByte(0x10)
	writeULEB128(&code, uint64(allocIdx))
	code.WriteByte(0x21)
	writeULEB128(&code, 1)

	// Zero shortcut: if n == 0 { buf[0] = '0'; return (buf << 32) | 1 }
	code.WriteByte(0x20)
	writeULEB128(&code, 0)
	code.WriteByte(0x50) // i64.eqz
	code.WriteByte(0x04)
	code.WriteByte(0x40)
	code.WriteByte(0x20)
	writeULEB128(&code, 1)
	code.WriteByte(0xA7) // i32.wrap_i64
	code.WriteByte(0x41) // i32.const '0' (48)
	writeSLEB128(&code, 48)
	code.WriteByte(0x3A) // i32.store8
	code.WriteByte(0x00)
	code.WriteByte(0x00)
	code.WriteByte(0x20)
	writeULEB128(&code, 1)
	code.WriteByte(0x42)
	writeSLEB128(&code, 32)
	code.WriteByte(0x86)
	code.WriteByte(0x42)
	writeSLEB128(&code, 1)
	code.WriteByte(0x84)
	code.WriteByte(0x0F)
	code.WriteByte(0x0B)

	// neg = (n < 0)
	code.WriteByte(0x20)
	writeULEB128(&code, 0)
	code.WriteByte(0x42)
	writeSLEB128(&code, 0)
	code.WriteByte(0x53) // i64.lt_s
	code.WriteByte(0xAC)
	code.WriteByte(0x22)
	writeULEB128(&code, 3)
	code.WriteByte(0x42)
	writeSLEB128(&code, 0)
	code.WriteByte(0x52) // ne 0
	code.WriteByte(0x04)
	code.WriteByte(0x40)
	code.WriteByte(0x42)
	writeSLEB128(&code, 0)
	code.WriteByte(0x20)
	writeULEB128(&code, 0)
	code.WriteByte(0x7D) // n = -n
	code.WriteByte(0x21)
	writeULEB128(&code, 0)
	code.WriteByte(0x0B)

	// pos = 31
	code.WriteByte(0x42)
	writeSLEB128(&code, 31)
	code.WriteByte(0x21)
	writeULEB128(&code, 2)

	// Loop while n > 0
	code.WriteByte(0x02) // block
	code.WriteByte(0x40)
	code.WriteByte(0x03) // loop
	code.WriteByte(0x40)
	code.WriteByte(0x20)
	writeULEB128(&code, 0)
	code.WriteByte(0x50) // eqz
	code.WriteByte(0x0D) // br_if 1
	writeULEB128(&code, 1)

	// digit = (n % 10) + 48; n = n / 10
	code.WriteByte(0x20)
	writeULEB128(&code, 0)
	code.WriteByte(0x42)
	writeSLEB128(&code, 10)
	code.WriteByte(0x81) // rem_s
	code.WriteByte(0x42)
	writeSLEB128(&code, 48)
	code.WriteByte(0x7C)
	code.WriteByte(0x21)
	writeULEB128(&code, 4)

	code.WriteByte(0x20)
	writeULEB128(&code, 0)
	code.WriteByte(0x42)
	writeSLEB128(&code, 10)
	code.WriteByte(0x7F) // div_s
	code.WriteByte(0x21)
	writeULEB128(&code, 0)

	// store8(buf + pos, digit)
	code.WriteByte(0x20)
	writeULEB128(&code, 1)
	code.WriteByte(0x20)
	writeULEB128(&code, 2)
	code.WriteByte(0x7C)
	code.WriteByte(0xA7)
	code.WriteByte(0x20)
	writeULEB128(&code, 4)
	code.WriteByte(0xA7)
	code.WriteByte(0x3A)
	code.WriteByte(0x00)
	code.WriteByte(0x00)

	// pos -= 1
	code.WriteByte(0x20)
	writeULEB128(&code, 2)
	code.WriteByte(0x42)
	writeSLEB128(&code, 1)
	code.WriteByte(0x7D)
	code.WriteByte(0x21)
	writeULEB128(&code, 2)

	code.WriteByte(0x0C)
	writeULEB128(&code, 0)
	code.WriteByte(0x0B)
	code.WriteByte(0x0B)

	// if neg != 0 { store8(buf + pos, '-'); pos -= 1 }
	code.WriteByte(0x20)
	writeULEB128(&code, 3)
	code.WriteByte(0x42)
	writeSLEB128(&code, 0)
	code.WriteByte(0x52)
	code.WriteByte(0x04)
	code.WriteByte(0x40)
	code.WriteByte(0x20)
	writeULEB128(&code, 1)
	code.WriteByte(0x20)
	writeULEB128(&code, 2)
	code.WriteByte(0x7C)
	code.WriteByte(0xA7)
	code.WriteByte(0x41)
	writeSLEB128(&code, 45) // '-'
	code.WriteByte(0x3A)
	code.WriteByte(0x00)
	code.WriteByte(0x00)
	code.WriteByte(0x20)
	writeULEB128(&code, 2)
	code.WriteByte(0x42)
	writeSLEB128(&code, 1)
	code.WriteByte(0x7D)
	code.WriteByte(0x21)
	writeULEB128(&code, 2)
	code.WriteByte(0x0B)

	// start = buf + pos + 1; length = 31 - pos
	code.WriteByte(0x20)
	writeULEB128(&code, 1)
	code.WriteByte(0x20)
	writeULEB128(&code, 2)
	code.WriteByte(0x7C)
	code.WriteByte(0x42)
	writeSLEB128(&code, 1)
	code.WriteByte(0x7C)
	code.WriteByte(0x42)
	writeSLEB128(&code, 32)
	code.WriteByte(0x86) // shl 32

	code.WriteByte(0x42)
	writeSLEB128(&code, 31)
	code.WriteByte(0x20)
	writeULEB128(&code, 2)
	code.WriteByte(0x7D) // 31 - pos
	code.WriteByte(0x84) // i64.or
	code.WriteByte(0x0B)

	var full bytes.Buffer
	writeULEB128(&full, 1)
	writeULEB128(&full, 5) // locals 1..5
	full.WriteByte(wasmTypeI64)
	full.Write(code.Bytes())
	return full.Bytes()
}

// emitListPushHelper emits __list_push(hdrPtr: i64, val: i64) -> i64 newHdrPtr
// Header layout: [len @ 0, dataPtr @ 8]. Allocates new [len+1, newDataPtr] preserving value semantics.
// Locals: 0=hdr, 1=val, 2=oldLen, 3=oldData, 4=newData, 5=newHdr, 6=i
func emitListPushHelper(allocIdx uint32) []byte {
	var code bytes.Buffer

	// oldLen = i64.load(hdr)
	code.WriteByte(0x20)
	writeULEB128(&code, 0)
	code.WriteByte(0xA7)
	code.WriteByte(0x29) // i64.load
	code.WriteByte(0x03)
	code.WriteByte(0x00)
	code.WriteByte(0x21)
	writeULEB128(&code, 2)

	// oldData = i64.load(hdr + 8)
	code.WriteByte(0x20)
	writeULEB128(&code, 0)
	code.WriteByte(0x42)
	writeSLEB128(&code, 8)
	code.WriteByte(0x7C)
	code.WriteByte(0xA7)
	code.WriteByte(0x29)
	code.WriteByte(0x03)
	code.WriteByte(0x00)
	code.WriteByte(0x21)
	writeULEB128(&code, 3)

	// newData = __alloc((oldLen + 1) * 8)
	code.WriteByte(0x20)
	writeULEB128(&code, 2)
	code.WriteByte(0x42)
	writeSLEB128(&code, 1)
	code.WriteByte(0x7C)
	code.WriteByte(0x42)
	writeSLEB128(&code, 8)
	code.WriteByte(0x7E) // mul
	code.WriteByte(0x10)
	writeULEB128(&code, uint64(allocIdx))
	code.WriteByte(0x21)
	writeULEB128(&code, 4)

	// Copy oldLen i64 elements from oldData to newData
	code.WriteByte(0x42)
	writeSLEB128(&code, 0)
	code.WriteByte(0x21)
	writeULEB128(&code, 6)
	code.WriteByte(0x02) // block
	code.WriteByte(0x40)
	code.WriteByte(0x03) // loop
	code.WriteByte(0x40)
	code.WriteByte(0x20)
	writeULEB128(&code, 6)
	code.WriteByte(0x20)
	writeULEB128(&code, 2)
	code.WriteByte(0x59) // ge_s
	code.WriteByte(0x0D)
	writeULEB128(&code, 1)

	// dst addr: newData + i*8
	code.WriteByte(0x20)
	writeULEB128(&code, 4)
	code.WriteByte(0x20)
	writeULEB128(&code, 6)
	code.WriteByte(0x42)
	writeSLEB128(&code, 8)
	code.WriteByte(0x7E)
	code.WriteByte(0x7C)
	code.WriteByte(0xA7)
	// load from oldData + i*8
	code.WriteByte(0x20)
	writeULEB128(&code, 3)
	code.WriteByte(0x20)
	writeULEB128(&code, 6)
	code.WriteByte(0x42)
	writeSLEB128(&code, 8)
	code.WriteByte(0x7E)
	code.WriteByte(0x7C)
	code.WriteByte(0xA7)
	code.WriteByte(0x29) // i64.load
	code.WriteByte(0x03)
	code.WriteByte(0x00)
	code.WriteByte(0x37) // i64.store
	code.WriteByte(0x03)
	code.WriteByte(0x00)

	// i += 1
	code.WriteByte(0x20)
	writeULEB128(&code, 6)
	code.WriteByte(0x42)
	writeSLEB128(&code, 1)
	code.WriteByte(0x7C)
	code.WriteByte(0x21)
	writeULEB128(&code, 6)
	code.WriteByte(0x0C)
	writeULEB128(&code, 0)
	code.WriteByte(0x0B)
	code.WriteByte(0x0B)

	// Store appended element: newData + oldLen*8 = val
	code.WriteByte(0x20)
	writeULEB128(&code, 4)
	code.WriteByte(0x20)
	writeULEB128(&code, 2)
	code.WriteByte(0x42)
	writeSLEB128(&code, 8)
	code.WriteByte(0x7E)
	code.WriteByte(0x7C)
	code.WriteByte(0xA7)
	code.WriteByte(0x20)
	writeULEB128(&code, 1)
	code.WriteByte(0x37)
	code.WriteByte(0x03)
	code.WriteByte(0x00)

	// newHdr = __alloc(16); store oldLen+1 @0, newData @8
	code.WriteByte(0x42)
	writeSLEB128(&code, 16)
	code.WriteByte(0x10)
	writeULEB128(&code, uint64(allocIdx))
	code.WriteByte(0x22)
	writeULEB128(&code, 5)
	code.WriteByte(0xA7)
	code.WriteByte(0x20)
	writeULEB128(&code, 2)
	code.WriteByte(0x42)
	writeSLEB128(&code, 1)
	code.WriteByte(0x7C)
	code.WriteByte(0x37)
	code.WriteByte(0x03)
	code.WriteByte(0x00)

	code.WriteByte(0x20)
	writeULEB128(&code, 5)
	code.WriteByte(0x42)
	writeSLEB128(&code, 8)
	code.WriteByte(0x7C)
	code.WriteByte(0xA7)
	code.WriteByte(0x20)
	writeULEB128(&code, 4)
	code.WriteByte(0x37)
	code.WriteByte(0x03)
	code.WriteByte(0x00)

	code.WriteByte(0x20)
	writeULEB128(&code, 5)
	code.WriteByte(0x0B)

	var full bytes.Buffer
	writeULEB128(&full, 1)
	writeULEB128(&full, 5) // locals 2..6
	full.WriteByte(wasmTypeI64)
	full.Write(code.Bytes())
	return full.Bytes()
}

func lookupArmVariant(wf *wasmFunc, subjKind string, arm ir.IRMatchArm) (wasmVariantMeta, bool) {
	if arm.Pattern == "_" || arm.LitKind != "" {
		return wasmVariantMeta{}, false
	}
	if arm.EnumName != "" {
		m, ok := wf.VariantByQual[arm.EnumName+"."+arm.Pattern]
		return m, ok
	}
	if strings.HasPrefix(subjKind, "enum:") {
		ename := enumNameOfKind(subjKind)
		m, ok := wf.VariantByQual[ename+"."+arm.Pattern]
		return m, ok
	}
	if len(arm.Binds) > 0 || (len(arm.Pattern) > 0 && arm.Pattern[0] >= 'A' && arm.Pattern[0] <= 'Z') {
		for _, m := range wf.VariantByQual {
			if m.EnumName != "" {
				if m2, ok := wf.VariantByQual[m.EnumName+"."+arm.Pattern]; ok {
					return m2, true
				}
			}
		}
	}
	return wasmVariantMeta{}, false
}

func inferMatchKind(wf *wasmFunc, expr ir.IRExpr) string {
	subjKind := ""
	if expr.Cond != nil {
		subjKind = inferExprKind(wf, *expr.Cond)
	}
	best := "i64"
	for _, arm := range expr.Arms {
		binds := arm.Binds
		if len(binds) == 0 && arm.Bind != "" {
			binds = []string{arm.Bind}
		}
		var saved map[string]string
		if len(binds) > 0 || (arm.LitKind == "" && arm.Pattern != "_" && arm.EnumName == "" && len(arm.Pattern) > 0 && arm.Pattern[0] >= 'a' && arm.Pattern[0] <= 'z') {
			saved = make(map[string]string)
			saveSet := func(name, k string) {
				if prev, ok := wf.LocalKind[name]; ok {
					saved[name] = prev
				} else {
					saved[name] = ""
				}
				wf.LocalKind[name] = k
			}
			if len(binds) > 0 {
				if meta, ok := lookupArmVariant(wf, subjKind, arm); ok {
					for bi, bname := range binds {
						fldKind := "i64"
						if bi < len(meta.Fields) {
							fldKind = semanticKindOf(meta.Fields[bi], wf.TypeByName, wf.EnumByName)
							if fldKind == "i64" && bi == 0 && meta.Fields[bi] != "Int" && meta.Fields[bi] != "Duration" && meta.Fields[bi] != "Cost" {
								if inner := enumInnerKind(subjKind); inner != "" {
									fldKind = inner
								}
							}
						}
						saveSet(bname, fldKind)
					}
				}
			} else if arm.Pattern != "_" {
				saveSet(arm.Pattern, subjKind)
			}
		}
		var ak string
		if len(arm.Stmts) > 0 {
			last := arm.Stmts[len(arm.Stmts)-1]
			if last.Expr != nil {
				ak = inferExprKind(wf, *last.Expr)
			}
		} else if arm.Body.Kind != "" {
			ak = inferExprKind(wf, arm.Body)
		}
		for name, prev := range saved {
			if prev == "" {
				delete(wf.LocalKind, name)
			} else {
				wf.LocalKind[name] = prev
			}
		}
		if ak == "f64" || ak == "str" || strings.HasPrefix(ak, "enum:") || strings.HasPrefix(ak, "struct:") || strings.HasPrefix(ak, "list:") || ak == "list" {
			return ak
		}
		if ak != "" {
			best = ak
		}
	}
	return best
}

func emitMatchExpr(code *bytes.Buffer, wf *wasmFunc, expr ir.IRExpr) error {
	if expr.Cond == nil {
		return fmt.Errorf("wasm match missing subject")
	}
	subjKind := inferExprKind(wf, *expr.Cond)
	subjType := wasmTypeI64
	if subjKind == "f64" {
		subjType = wasmTypeF64
	}
	subjSlot := wf.allocTemp(subjType)
	if err := emitExpr(code, wf, *expr.Cond); err != nil {
		return err
	}
	code.WriteByte(0x21)
	writeULEB128(code, uint64(subjSlot))

	resKind := inferExprKind(wf, expr)
	resType := wasmTypeI64
	if resKind == "f64" {
		resType = wasmTypeF64
	}

	return emitMatchArms(code, wf, expr.Arms, subjSlot, subjKind, resType)
}

func emitMatchArms(code *bytes.Buffer, wf *wasmFunc, arms []ir.IRMatchArm, subjSlot uint32, subjKind string, resType byte) error {
	if len(arms) == 0 {
		if resType == wasmTypeF64 {
			emitF64Const(code, 0)
		} else {
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
		}
		return nil
	}
	arm := arms[0]

	wf.BlockDepth++
	code.WriteByte(0x02) // block $next (result resType)
	code.WriteByte(resType)
	nextDepth := wf.BlockDepth

	wf.BlockDepth++
	code.WriteByte(0x02) // block $miss (void)
	code.WriteByte(0x40)
	missDepth := wf.BlockDepth

	meta, matchedMeta := lookupArmVariant(wf, subjKind, arm)
	isEnumArm := matchedMeta

	if arm.Pattern == "_" {
		// always matches
	} else if isEnumArm && matchedMeta {
		code.WriteByte(0x20)
		writeULEB128(code, uint64(subjSlot))
		code.WriteByte(0xA7)
		code.WriteByte(0x29) // i64.load(tagID)
		code.WriteByte(0x03)
		code.WriteByte(0x00)
		code.WriteByte(0x42)
		writeSLEB128(code, meta.TagID)
		code.WriteByte(0x52) // i64.ne
		code.WriteByte(0x0D) // br_if $miss
		writeULEB128(code, uint64(wf.BlockDepth-missDepth))

		binds := arm.Binds
		if len(binds) == 0 && arm.Bind != "" {
			binds = []string{arm.Bind}
		}
		for bi, bname := range binds {
			fldKind := "i64"
			if bi < len(meta.Fields) {
				fldKind = semanticKindOf(meta.Fields[bi], wf.TypeByName, wf.EnumByName)
				if fldKind == "i64" && bi == 0 && meta.Fields[bi] != "Int" && meta.Fields[bi] != "Duration" && meta.Fields[bi] != "Cost" {
					if inner := enumInnerKind(subjKind); inner != "" {
						fldKind = inner
					}
				}
			}
			bslot := wf.ensureLocal(bname, fldKind)
			code.WriteByte(0x20)
			writeULEB128(code, uint64(subjSlot))
			code.WriteByte(0x42)
			writeSLEB128(code, int64((1+bi)*8))
			code.WriteByte(0x7C)
			code.WriteByte(0xA7)
			code.WriteByte(0x29)
			code.WriteByte(0x03)
			code.WriteByte(0x00)
			if fldKind == "f64" {
				code.WriteByte(0xBF)
			}
			code.WriteByte(0x21)
			writeULEB128(code, uint64(bslot))
		}
	} else if arm.LitKind != "" {
		switch arm.LitKind {
		case "int":
			iv, _ := strconv.ParseInt(arm.Pattern, 10, 64)
			code.WriteByte(0x20)
			writeULEB128(code, uint64(subjSlot))
			code.WriteByte(0x42)
			writeSLEB128(code, iv)
			code.WriteByte(0x52) // i64.ne
			code.WriteByte(0x0D)
			writeULEB128(code, uint64(wf.BlockDepth-missDepth))
		case "float":
			fv, _ := strconv.ParseFloat(arm.Pattern, 64)
			code.WriteByte(0x20)
			writeULEB128(code, uint64(subjSlot))
			emitF64Const(code, fv)
			code.WriteByte(0x62) // f64.ne
			code.WriteByte(0x0D)
			writeULEB128(code, uint64(wf.BlockDepth-missDepth))
		case "bool":
			bv := int64(0)
			if arm.Pattern == "true" {
				bv = 1
			}
			code.WriteByte(0x20)
			writeULEB128(code, uint64(subjSlot))
			code.WriteByte(0x42)
			writeSLEB128(code, bv)
			code.WriteByte(0x52) // i64.ne
			code.WriteByte(0x0D)
			writeULEB128(code, uint64(wf.BlockDepth-missDepth))
		case "string":
			info, ok := wf.StringInterns[arm.Pattern]
			if !ok {
				return fmt.Errorf("wasm uninterned match string %q", arm.Pattern)
			}
			packed := int64((uint64(info.Offset) << 32) | uint64(info.Length))
			code.WriteByte(0x20)
			writeULEB128(code, uint64(subjSlot))
			code.WriteByte(0x42)
			writeSLEB128(code, packed)
			code.WriteByte(0x10)
			writeULEB128(code, uint64(wf.StrEqIdx))
			code.WriteByte(0x50) // eqz
			code.WriteByte(0x0D)
			writeULEB128(code, uint64(wf.BlockDepth-missDepth))
		}
	} else {
		// Variable catch-all bind
		bslot := wf.ensureLocal(arm.Pattern, subjKind)
		code.WriteByte(0x20)
		writeULEB128(code, uint64(subjSlot))
		code.WriteByte(0x21)
		writeULEB128(code, uint64(bslot))
	}

	if arm.Guard != nil {
		if err := emitExpr(code, wf, *arm.Guard); err != nil {
			return err
		}
		code.WriteByte(0x42)
		writeSLEB128(code, 0)
		code.WriteByte(0x51) // guard == 0
		code.WriteByte(0x0D)
		writeULEB128(code, uint64(wf.BlockDepth-missDepth))
	}

	if len(arm.Stmts) > 0 {
		for si, st := range arm.Stmts {
			if err := emitStmt(code, wf, st, si == len(arm.Stmts)-1); err != nil {
				return err
			}
		}
	} else if arm.Body.Kind != "" {
		if resType == wasmTypeF64 {
			if err := emitExprAsF64(code, wf, arm.Body); err != nil {
				return err
			}
		} else {
			if err := emitExpr(code, wf, arm.Body); err != nil {
				return err
			}
		}
	} else {
		if resType == wasmTypeF64 {
			emitF64Const(code, 0)
		} else {
			code.WriteByte(0x42)
			writeSLEB128(code, 0)
		}
	}
	// If body type wasn't matched cleanly (e.g., returned i64 when expected f64), leave as emitted.
	code.WriteByte(0x0C) // br $next
	writeULEB128(code, uint64(wf.BlockDepth-nextDepth))

	code.WriteByte(0x0B) // end $miss
	wf.BlockDepth--

	if err := emitMatchArms(code, wf, arms[1:], subjSlot, subjKind, resType); err != nil {
		return err
	}

	code.WriteByte(0x0B) // end $next
	wf.BlockDepth--
	return nil
}
