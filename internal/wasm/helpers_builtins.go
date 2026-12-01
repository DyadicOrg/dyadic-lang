package wasm

import "bytes"

type wasmCodeBuf struct {
	bytes.Buffer
}

func (w *wasmCodeBuf) localGet(idx uint64) {
	w.WriteByte(0x20)
	writeULEB128(&w.Buffer, idx)
}

func (w *wasmCodeBuf) localSet(idx uint64) {
	w.WriteByte(0x21)
	writeULEB128(&w.Buffer, idx)
}

func (w *wasmCodeBuf) i64Const(v int64) {
	w.WriteByte(0x42)
	writeSLEB128(&w.Buffer, v)
}

func (w *wasmCodeBuf) call(fnIdx uint32) {
	w.WriteByte(0x10)
	writeULEB128(&w.Buffer, uint64(fnIdx))
}

func (w *wasmCodeBuf) loadI64() {
	w.WriteByte(0x29)
	w.WriteByte(0x03)
	w.WriteByte(0x00)
}

func (w *wasmCodeBuf) storeI64() {
	w.WriteByte(0x37)
	w.WriteByte(0x03)
	w.WriteByte(0x00)
}

func (w *wasmCodeBuf) loadByteU32() {
	w.WriteByte(0x2D)
	w.WriteByte(0x00)
	w.WriteByte(0x00)
}

func (w *wasmCodeBuf) finish(extraI64Locals uint64) []byte {
	w.WriteByte(0x0B) // end function
	var full bytes.Buffer
	if extraI64Locals == 0 {
		writeULEB128(&full, 0)
	} else {
		writeULEB128(&full, 1)
		writeULEB128(&full, extraI64Locals)
		full.WriteByte(wasmTypeI64)
	}
	full.Write(w.Bytes())
	return full.Bytes()
}

func (w *wasmCodeBuf) unpackStr(argIdx, ptrIdx, lenIdx uint64) {
	w.localGet(argIdx)
	w.i64Const(32)
	w.WriteByte(0x88) // i64.shr_u
	w.localSet(ptrIdx)

	w.localGet(argIdx)
	w.i64Const(0xFFFFFFFF)
	w.WriteByte(0x83) // i64.and
	w.localSet(lenIdx)
}

func (w *wasmCodeBuf) unpackList(hdrIdx, lenIdx, dataIdx uint64) {
	w.localGet(hdrIdx)
	w.WriteByte(0xA7) // i32.wrap_i64
	w.loadI64()
	w.localSet(lenIdx)

	w.localGet(hdrIdx)
	w.i64Const(8)
	w.WriteByte(0x7C) // i64.add
	w.WriteByte(0xA7)
	w.loadI64()
	w.localSet(dataIdx)
}

// emitStrContainsHelper emits __str_contains(hay: i64, sub: i64) -> i64
// Locals: 0=hay, 1=sub, 2=hptr, 3=hlen, 4=sptr, 5=slen, 6=limit, 7=i, 8=j, 9=ok
func emitStrContainsHelper() []byte {
	var w wasmCodeBuf
	w.unpackStr(0, 2, 3)
	w.unpackStr(1, 4, 5)

	// if slen == 0 { return 1 }
	w.localGet(5)
	w.WriteByte(0x50) // eqz
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(1)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	// if slen > hlen { return 0 }
	w.localGet(5)
	w.localGet(3)
	w.WriteByte(0x55) // i64.gt_s
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(0)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	// limit = hlen - slen; i = 0
	w.localGet(3)
	w.localGet(5)
	w.WriteByte(0x7D)
	w.localSet(6)
	w.i64Const(0)
	w.localSet(7)

	w.WriteByte(0x02) // block $done
	w.WriteByte(0x40)
	w.WriteByte(0x03) // loop $outer
	w.WriteByte(0x40)

	// if i > limit { br $done }
	w.localGet(7)
	w.localGet(6)
	w.WriteByte(0x55) // gt_s
	w.WriteByte(0x0D)
	writeULEB128(&w.Buffer, 1)

	w.i64Const(1)
	w.localSet(9) // ok = 1
	w.i64Const(0)
	w.localSet(8) // j = 0

	w.WriteByte(0x02) // block $after_inner
	w.WriteByte(0x40)
	w.WriteByte(0x03) // loop $inner
	w.WriteByte(0x40)

	// if j >= slen { br $after_inner }
	w.localGet(8)
	w.localGet(5)
	w.WriteByte(0x59) // ge_s
	w.WriteByte(0x0D)
	writeULEB128(&w.Buffer, 1)

	// mem[hptr + i + j] != mem[sptr + j]
	w.localGet(2)
	w.localGet(7)
	w.WriteByte(0x7C)
	w.localGet(8)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadByteU32()

	w.localGet(4)
	w.localGet(8)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadByteU32()

	w.WriteByte(0x47) // i32.ne
	w.WriteByte(0x04) // if (label 0)
	w.WriteByte(0x40)
	w.i64Const(0)
	w.localSet(9)     // ok = 0
	w.WriteByte(0x0C) // br $after_inner (label 2: 0=if, 1=$inner, 2=$after_inner)
	writeULEB128(&w.Buffer, 2)
	w.WriteByte(0x0B)

	// j += 1; br $inner
	w.localGet(8)
	w.i64Const(1)
	w.WriteByte(0x7C)
	w.localSet(8)
	w.WriteByte(0x0C)
	writeULEB128(&w.Buffer, 0)
	w.WriteByte(0x0B) // end $inner
	w.WriteByte(0x0B) // end $after_inner

	// if ok != 0 { return 1 }
	w.localGet(9)
	w.i64Const(0)
	w.WriteByte(0x52) // ne
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(1)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	// i += 1; br $outer
	w.localGet(7)
	w.i64Const(1)
	w.WriteByte(0x7C)
	w.localSet(7)
	w.WriteByte(0x0C)
	writeULEB128(&w.Buffer, 0)
	w.WriteByte(0x0B) // end $outer
	w.WriteByte(0x0B) // end $done

	w.i64Const(0)
	return w.finish(8)
}

// emitStrStartsWithHelper emits __str_starts_with(s: i64, pref: i64) -> i64
// Locals: 0=s, 1=pref, 2=sptr, 3=slen, 4=pptr, 5=plen, 6=i
func emitStrStartsWithHelper() []byte {
	var w wasmCodeBuf
	w.unpackStr(0, 2, 3)
	w.unpackStr(1, 4, 5)

	w.localGet(5)
	w.WriteByte(0x50) // plen == 0
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(1)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	w.localGet(5)
	w.localGet(3)
	w.WriteByte(0x55) // plen > slen
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(0)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	w.i64Const(0)
	w.localSet(6)

	w.WriteByte(0x02) // block $done
	w.WriteByte(0x40)
	w.WriteByte(0x03) // loop $top
	w.WriteByte(0x40)

	w.localGet(6)
	w.localGet(5)
	w.WriteByte(0x59) // i >= plen
	w.WriteByte(0x0D)
	writeULEB128(&w.Buffer, 1)

	w.localGet(2)
	w.localGet(6)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadByteU32()

	w.localGet(4)
	w.localGet(6)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadByteU32()

	w.WriteByte(0x47)
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(0)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	w.localGet(6)
	w.i64Const(1)
	w.WriteByte(0x7C)
	w.localSet(6)
	w.WriteByte(0x0C)
	writeULEB128(&w.Buffer, 0)

	w.WriteByte(0x0B) // end $top
	w.WriteByte(0x0B) // end $done

	w.i64Const(1)
	return w.finish(5)
}

// emitStrEndsWithHelper emits __str_ends_with(s: i64, suf: i64) -> i64
// Locals: 0=s, 1=suf, 2=sptr, 3=slen, 4=uptr, 5=ulen, 6=base, 7=i
func emitStrEndsWithHelper() []byte {
	var w wasmCodeBuf
	w.unpackStr(0, 2, 3)
	w.unpackStr(1, 4, 5)

	w.localGet(5)
	w.WriteByte(0x50)
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(1)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	w.localGet(5)
	w.localGet(3)
	w.WriteByte(0x55)
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(0)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	// base = sptr + (slen - ulen)
	w.localGet(2)
	w.localGet(3)
	w.localGet(5)
	w.WriteByte(0x7D)
	w.WriteByte(0x7C)
	w.localSet(6)

	w.i64Const(0)
	w.localSet(7)

	w.WriteByte(0x02) // block $done
	w.WriteByte(0x40)
	w.WriteByte(0x03) // loop $top
	w.WriteByte(0x40)

	w.localGet(7)
	w.localGet(5)
	w.WriteByte(0x59)
	w.WriteByte(0x0D)
	writeULEB128(&w.Buffer, 1)

	w.localGet(6)
	w.localGet(7)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadByteU32()

	w.localGet(4)
	w.localGet(7)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadByteU32()

	w.WriteByte(0x47)
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(0)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	w.localGet(7)
	w.i64Const(1)
	w.WriteByte(0x7C)
	w.localSet(7)
	w.WriteByte(0x0C)
	writeULEB128(&w.Buffer, 0)

	w.WriteByte(0x0B) // end $top
	w.WriteByte(0x0B) // end $done

	w.i64Const(1)
	return w.finish(6)
}

// emitListContainsI64Helper emits __list_contains_i64(hdr: i64, target: i64) -> i64
// Locals: 0=hdr, 1=target, 2=n, 3=data, 4=i
func emitListContainsI64Helper() []byte {
	var w wasmCodeBuf
	w.unpackList(0, 2, 3)
	w.i64Const(0)
	w.localSet(4)

	w.WriteByte(0x02)
	w.WriteByte(0x40)
	w.WriteByte(0x03)
	w.WriteByte(0x40)

	w.localGet(4)
	w.localGet(2)
	w.WriteByte(0x59) // i >= n
	w.WriteByte(0x0D)
	writeULEB128(&w.Buffer, 1)

	w.localGet(3)
	w.localGet(4)
	w.i64Const(8)
	w.WriteByte(0x7E)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadI64()
	w.localGet(1)
	w.WriteByte(0x51) // i64.eq
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(1)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	w.localGet(4)
	w.i64Const(1)
	w.WriteByte(0x7C)
	w.localSet(4)
	w.WriteByte(0x0C)
	writeULEB128(&w.Buffer, 0)

	w.WriteByte(0x0B)
	w.WriteByte(0x0B)
	w.i64Const(0)
	return w.finish(3)
}

// emitListContainsStrHelper emits __list_contains_str(hdr: i64, target: i64) -> i64
// Locals: 0=hdr, 1=target, 2=n, 3=data, 4=i
func emitListContainsStrHelper(strEqIdx uint32) []byte {
	var w wasmCodeBuf
	w.unpackList(0, 2, 3)
	w.i64Const(0)
	w.localSet(4)

	w.WriteByte(0x02)
	w.WriteByte(0x40)
	w.WriteByte(0x03)
	w.WriteByte(0x40)

	w.localGet(4)
	w.localGet(2)
	w.WriteByte(0x59) // i >= n
	w.WriteByte(0x0D)
	writeULEB128(&w.Buffer, 1)

	w.localGet(3)
	w.localGet(4)
	w.i64Const(8)
	w.WriteByte(0x7E)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadI64()
	w.localGet(1)
	w.call(strEqIdx)
	w.i64Const(0)
	w.WriteByte(0x52) // ne 0
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(1)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	w.localGet(4)
	w.i64Const(1)
	w.WriteByte(0x7C)
	w.localSet(4)
	w.WriteByte(0x0C)
	writeULEB128(&w.Buffer, 0)

	w.WriteByte(0x0B)
	w.WriteByte(0x0B)
	w.i64Const(0)
	return w.finish(3)
}

// emitStrSliceHelper emits __str_slice(s: i64, start: i64, end: i64) -> i64
// Locals: 0=s, 1=start, 2=end, 3=ptr, 4=slen
func emitStrSliceHelper() []byte {
	var w wasmCodeBuf
	w.unpackStr(0, 3, 4)

	// clamp start in [0, slen]
	w.localGet(1)
	w.i64Const(0)
	w.WriteByte(0x53) // lt_s
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(0)
	w.localSet(1)
	w.WriteByte(0x0B)

	w.localGet(1)
	w.localGet(4)
	w.WriteByte(0x55) // gt_s
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.localGet(4)
	w.localSet(1)
	w.WriteByte(0x0B)

	// clamp end in [start, slen]
	w.localGet(2)
	w.localGet(4)
	w.WriteByte(0x55)
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.localGet(4)
	w.localSet(2)
	w.WriteByte(0x0B)

	w.localGet(2)
	w.localGet(1)
	w.WriteByte(0x53)
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.localGet(1)
	w.localSet(2)
	w.WriteByte(0x0B)

	// return ((ptr + start) << 32) | (end - start)
	w.localGet(3)
	w.localGet(1)
	w.WriteByte(0x7C)
	w.i64Const(32)
	w.WriteByte(0x86) // shl
	w.localGet(2)
	w.localGet(1)
	w.WriteByte(0x7D)
	w.WriteByte(0x84) // or
	return w.finish(2)
}

// emitListSliceHelper emits __list_slice(hdr: i64, start: i64, end: i64) -> i64
// Locals: 0=hdr, 1=start, 2=end, 3=oldLen, 4=oldData, 5=newLen, 6=newHdr, 7=newData, 8=i
func emitListSliceHelper(allocIdx uint32) []byte {
	var w wasmCodeBuf
	w.unpackList(0, 3, 4)

	// clamp start in [0, oldLen], end in [start, oldLen]
	w.localGet(1)
	w.i64Const(0)
	w.WriteByte(0x53)
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(0)
	w.localSet(1)
	w.WriteByte(0x0B)

	w.localGet(1)
	w.localGet(3)
	w.WriteByte(0x55)
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.localGet(3)
	w.localSet(1)
	w.WriteByte(0x0B)

	w.localGet(2)
	w.localGet(3)
	w.WriteByte(0x55)
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.localGet(3)
	w.localSet(2)
	w.WriteByte(0x0B)

	w.localGet(2)
	w.localGet(1)
	w.WriteByte(0x53)
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.localGet(1)
	w.localSet(2)
	w.WriteByte(0x0B)

	w.localGet(2)
	w.localGet(1)
	w.WriteByte(0x7D)
	w.localSet(5) // newLen

	w.i64Const(16)
	w.call(allocIdx)
	w.localSet(6) // newHdr

	w.localGet(5)
	w.i64Const(8)
	w.WriteByte(0x7E)
	w.call(allocIdx)
	w.localSet(7) // newData

	// Store header [newLen, newData]
	w.localGet(6)
	w.WriteByte(0xA7)
	w.localGet(5)
	w.storeI64()

	w.localGet(6)
	w.i64Const(8)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.localGet(7)
	w.storeI64()

	w.i64Const(0)
	w.localSet(8) // i = 0

	w.WriteByte(0x02)
	w.WriteByte(0x40)
	w.WriteByte(0x03)
	w.WriteByte(0x40)

	w.localGet(8)
	w.localGet(5)
	w.WriteByte(0x59)
	w.WriteByte(0x0D)
	writeULEB128(&w.Buffer, 1)

	// newData[i] = oldData[start + i]
	w.localGet(7)
	w.localGet(8)
	w.i64Const(8)
	w.WriteByte(0x7E)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)

	w.localGet(4)
	w.localGet(1)
	w.localGet(8)
	w.WriteByte(0x7C)
	w.i64Const(8)
	w.WriteByte(0x7E)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadI64()
	w.storeI64()

	w.localGet(8)
	w.i64Const(1)
	w.WriteByte(0x7C)
	w.localSet(8)
	w.WriteByte(0x0C)
	writeULEB128(&w.Buffer, 0)

	w.WriteByte(0x0B)
	w.WriteByte(0x0B)
	w.localGet(6)
	return w.finish(6)
}

// emitListSumHelper emits __list_sum(hdr: i64) -> i64
// Locals: 0=hdr, 1=n, 2=data, 3=i, 4=acc
func emitListSumHelper() []byte {
	var w wasmCodeBuf
	w.unpackList(0, 1, 2)
	w.i64Const(0)
	w.localSet(3)
	w.i64Const(0)
	w.localSet(4)

	w.WriteByte(0x02)
	w.WriteByte(0x40)
	w.WriteByte(0x03)
	w.WriteByte(0x40)

	w.localGet(3)
	w.localGet(1)
	w.WriteByte(0x59)
	w.WriteByte(0x0D)
	writeULEB128(&w.Buffer, 1)

	w.localGet(4)
	w.localGet(2)
	w.localGet(3)
	w.i64Const(8)
	w.WriteByte(0x7E)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadI64()
	w.WriteByte(0x7C)
	w.localSet(4)

	w.localGet(3)
	w.i64Const(1)
	w.WriteByte(0x7C)
	w.localSet(3)
	w.WriteByte(0x0C)
	writeULEB128(&w.Buffer, 0)

	w.WriteByte(0x0B)
	w.WriteByte(0x0B)
	w.localGet(4)
	return w.finish(4)
}

// emitListExtremumHelper emits __list_min (findMax=false) or __list_max (findMax=true)
// Locals: 0=hdr, 1=n, 2=data, 3=i, 4=best, 5=cur
func emitListExtremumHelper(findMax bool) []byte {
	var w wasmCodeBuf
	w.unpackList(0, 1, 2)

	// if n <= 0 { return 0 }
	w.localGet(1)
	w.i64Const(0)
	w.WriteByte(0x57) // le_s
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(0)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	w.localGet(2)
	w.WriteByte(0xA7)
	w.loadI64()
	w.localSet(4) // best = data[0]
	w.i64Const(1)
	w.localSet(3) // i = 1

	w.WriteByte(0x02)
	w.WriteByte(0x40)
	w.WriteByte(0x03)
	w.WriteByte(0x40)

	w.localGet(3)
	w.localGet(1)
	w.WriteByte(0x59)
	w.WriteByte(0x0D)
	writeULEB128(&w.Buffer, 1)

	w.localGet(2)
	w.localGet(3)
	w.i64Const(8)
	w.WriteByte(0x7E)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadI64()
	w.localSet(5)

	w.localGet(5)
	w.localGet(4)
	if findMax {
		w.WriteByte(0x55) // cur > best
	} else {
		w.WriteByte(0x53) // cur < best
	}
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.localGet(5)
	w.localSet(4)
	w.WriteByte(0x0B)

	w.localGet(3)
	w.i64Const(1)
	w.WriteByte(0x7C)
	w.localSet(3)
	w.WriteByte(0x0C)
	writeULEB128(&w.Buffer, 0)

	w.WriteByte(0x0B)
	w.WriteByte(0x0B)
	w.localGet(4)
	return w.finish(5)
}

// emitListReverseHelper emits __list_reverse(hdr: i64) -> i64
// Locals: 0=hdr, 1=n, 2=oldData, 3=newHdr, 4=newData, 5=i
func emitListReverseHelper(allocIdx uint32) []byte {
	var w wasmCodeBuf
	w.unpackList(0, 1, 2)

	w.i64Const(16)
	w.call(allocIdx)
	w.localSet(3)

	w.localGet(1)
	w.i64Const(8)
	w.WriteByte(0x7E)
	w.call(allocIdx)
	w.localSet(4)

	w.localGet(3)
	w.WriteByte(0xA7)
	w.localGet(1)
	w.storeI64()

	w.localGet(3)
	w.i64Const(8)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.localGet(4)
	w.storeI64()

	w.i64Const(0)
	w.localSet(5)

	w.WriteByte(0x02)
	w.WriteByte(0x40)
	w.WriteByte(0x03)
	w.WriteByte(0x40)

	w.localGet(5)
	w.localGet(1)
	w.WriteByte(0x59)
	w.WriteByte(0x0D)
	writeULEB128(&w.Buffer, 1)

	// newData[i] = oldData[n - 1 - i]
	w.localGet(4)
	w.localGet(5)
	w.i64Const(8)
	w.WriteByte(0x7E)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)

	w.localGet(2)
	w.localGet(1)
	w.i64Const(1)
	w.WriteByte(0x7D)
	w.localGet(5)
	w.WriteByte(0x7D)
	w.i64Const(8)
	w.WriteByte(0x7E)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadI64()
	w.storeI64()

	w.localGet(5)
	w.i64Const(1)
	w.WriteByte(0x7C)
	w.localSet(5)
	w.WriteByte(0x0C)
	writeULEB128(&w.Buffer, 0)

	w.WriteByte(0x0B)
	w.WriteByte(0x0B)
	w.localGet(3)
	return w.finish(5)
}

// emitStrCmpHelper emits __str_cmp(a: i64, b: i64) -> i64 (-1, 0, 1)
// Locals: 0=a, 1=b, 2=aptr, 3=alen, 4=bptr, 5=blen, 6=minLen, 7=i, 8=ac, 9=bc
func emitStrCmpHelper() []byte {
	var w wasmCodeBuf
	w.localGet(0)
	w.localGet(1)
	w.WriteByte(0x51) // eq
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(0)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	w.unpackStr(0, 2, 3)
	w.unpackStr(1, 4, 5)

	// minLen = min(alen, blen)
	w.localGet(3)
	w.localGet(5)
	w.WriteByte(0x53) // lt_s
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.localGet(3)
	w.localSet(6)
	w.WriteByte(0x05)
	w.localGet(5)
	w.localSet(6)
	w.WriteByte(0x0B)

	w.i64Const(0)
	w.localSet(7)

	w.WriteByte(0x02) // block
	w.WriteByte(0x40)
	w.WriteByte(0x03) // loop
	w.WriteByte(0x40)

	w.localGet(7)
	w.localGet(6)
	w.WriteByte(0x59) // ge_s
	w.WriteByte(0x0D)
	writeULEB128(&w.Buffer, 1)

	w.localGet(2)
	w.localGet(7)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadByteU32()
	w.WriteByte(0xAD) // i64.extend_i32_u
	w.localSet(8)

	w.localGet(4)
	w.localGet(7)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadByteU32()
	w.WriteByte(0xAD)
	w.localSet(9)

	w.localGet(8)
	w.localGet(9)
	w.WriteByte(0x53) // ac < bc
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(-1)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	w.localGet(8)
	w.localGet(9)
	w.WriteByte(0x55) // ac > bc
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(1)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	w.localGet(7)
	w.i64Const(1)
	w.WriteByte(0x7C)
	w.localSet(7)
	w.WriteByte(0x0C)
	writeULEB128(&w.Buffer, 0)

	w.WriteByte(0x0B)
	w.WriteByte(0x0B)

	w.localGet(3)
	w.localGet(5)
	w.WriteByte(0x53) // alen < blen
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(-1)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	w.localGet(3)
	w.localGet(5)
	w.WriteByte(0x55) // alen > blen
	w.WriteByte(0x04)
	w.WriteByte(0x40)
	w.i64Const(1)
	w.WriteByte(0x0F)
	w.WriteByte(0x0B)

	w.i64Const(0)
	return w.finish(8)
}

// emitListConcatHelper emits __list_concat(aHdr: i64, bHdr: i64) -> i64
// Locals: 0=aHdr, 1=bHdr, 2=aLen, 3=aData, 4=bLen, 5=bData, 6=totLen, 7=newHdr, 8=newData, 9=i
func emitListConcatHelper(allocIdx uint32) []byte {
	var w wasmCodeBuf
	w.unpackList(0, 2, 3)
	w.unpackList(1, 4, 5)

	w.localGet(2)
	w.localGet(4)
	w.WriteByte(0x7C)
	w.localSet(6) // totLen = aLen + bLen

	w.i64Const(16)
	w.call(allocIdx)
	w.localSet(7) // newHdr

	// alloc max(totLen * 8, 8)
	w.localGet(6)
	w.i64Const(8)
	w.WriteByte(0x7E)
	w.call(allocIdx)
	w.localSet(8) // newData

	w.localGet(7)
	w.WriteByte(0xA7)
	w.localGet(6)
	w.storeI64()

	w.localGet(7)
	w.i64Const(8)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.localGet(8)
	w.storeI64()

	// Copy a
	w.i64Const(0)
	w.localSet(9)
	w.WriteByte(0x02)
	w.WriteByte(0x40)
	w.WriteByte(0x03)
	w.WriteByte(0x40)
	w.localGet(9)
	w.localGet(2)
	w.WriteByte(0x59)
	w.WriteByte(0x0D)
	writeULEB128(&w.Buffer, 1)

	w.localGet(8)
	w.localGet(9)
	w.i64Const(8)
	w.WriteByte(0x7E)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.localGet(3)
	w.localGet(9)
	w.i64Const(8)
	w.WriteByte(0x7E)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadI64()
	w.storeI64()

	w.localGet(9)
	w.i64Const(1)
	w.WriteByte(0x7C)
	w.localSet(9)
	w.WriteByte(0x0C)
	writeULEB128(&w.Buffer, 0)
	w.WriteByte(0x0B)
	w.WriteByte(0x0B)

	// Copy b into newData[aLen + i]
	w.i64Const(0)
	w.localSet(9)
	w.WriteByte(0x02)
	w.WriteByte(0x40)
	w.WriteByte(0x03)
	w.WriteByte(0x40)
	w.localGet(9)
	w.localGet(4)
	w.WriteByte(0x59)
	w.WriteByte(0x0D)
	writeULEB128(&w.Buffer, 1)

	w.localGet(8)
	w.localGet(2)
	w.localGet(9)
	w.WriteByte(0x7C)
	w.i64Const(8)
	w.WriteByte(0x7E)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.localGet(5)
	w.localGet(9)
	w.i64Const(8)
	w.WriteByte(0x7E)
	w.WriteByte(0x7C)
	w.WriteByte(0xA7)
	w.loadI64()
	w.storeI64()

	w.localGet(9)
	w.i64Const(1)
	w.WriteByte(0x7C)
	w.localSet(9)
	w.WriteByte(0x0C)
	writeULEB128(&w.Buffer, 0)
	w.WriteByte(0x0B)
	w.WriteByte(0x0B)

	w.localGet(7)
	return w.finish(8)
}
