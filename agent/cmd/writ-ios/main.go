package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"time"
	"unsafe"
)

const maxInput = 4 << 20

func main() {}

func input(p *C.uint8_t, n C.size_t) ([]byte, bool) {
	if n > maxInput {
		return nil, false
	}
	if p == nil || n == 0 {
		return nil, true
	}
	return C.GoBytes(unsafe.Pointer(p), C.int(n)), true
}

func reply(out **C.uint8_t, outLen *C.size_t, b []byte, err error) C.int32_t {
	code := C.int32_t(0)
	if err != nil {
		b, code = []byte(err.Error()), 1
	}
	if out != nil && outLen != nil {
		*out, *outLen = nil, 0
		if len(b) > 0 {
			*out = (*C.uint8_t)(C.CBytes(b))
			*outLen = C.size_t(len(b))
		}
	}
	clear(b)
	return code
}

func refused(out **C.uint8_t, outLen *C.size_t) C.int32_t {
	return reply(out, outLen, nil, errInput)
}

//export WritFree
func WritFree(p unsafe.Pointer) { C.free(p) }

//export WritKeys
func WritKeys(out **C.uint8_t, outLen *C.size_t) C.int32_t {
	b, err := generate()
	return reply(out, outLen, b, err)
}

//export WritInspect
func WritInspect(bundle *C.uint8_t, bundleLen C.size_t, keys *C.uint8_t, keysLen C.size_t, out **C.uint8_t, outLen *C.size_t) C.int32_t {
	n, ok1 := input(bundle, bundleLen)
	k, ok2 := input(keys, keysLen)
	defer clear(k)
	if !ok1 || !ok2 {
		return refused(out, outLen)
	}
	b, err := inspect(n, k)
	return reply(out, outLen, b, err)
}

//export WritStart
func WritStart(dir *C.char, bundle *C.uint8_t, bundleLen C.size_t, keys *C.uint8_t, keysLen C.size_t, fd C.int32_t, out **C.uint8_t, outLen *C.size_t) C.int32_t {
	n, ok1 := input(bundle, bundleLen)
	k, ok2 := input(keys, keysLen)
	defer clear(k)
	if dir == nil || !ok1 || !ok2 {
		return refused(out, outLen)
	}
	return reply(out, outLen, nil, coded(startFD(C.GoString(dir), n, k, int(fd))))
}

//export WritStop
func WritStop() { stop() }

//export WritReset
func WritReset(dir *C.char, out **C.uint8_t, outLen *C.size_t) C.int32_t {
	if dir == nil {
		return refused(out, outLen)
	}
	return reply(out, outLen, nil, reset(C.GoString(dir)))
}

//export WritWake
func WritWake() { wake() }

//export WritPathChanged
func WritPathChanged() { pathChanged() }

//export WritWaitChange
func WritWaitChange(after C.uint64_t, ms C.int32_t) C.uint64_t {
	return C.uint64_t(waitChange(uint64(after), time.Duration(ms)*time.Millisecond))
}

//export WritReload
func WritReload(out **C.uint8_t, outLen *C.size_t) C.int32_t {
	return reply(out, outLen, nil, reload())
}

//export WritStatus
func WritStatus(out **C.uint8_t, outLen *C.size_t) C.int32_t {
	b, err := status()
	return reply(out, outLen, b, err)
}

//export WritJoinStart
func WritJoinStart(dir *C.char, ticket *C.uint8_t, ticketLen C.size_t, keys *C.uint8_t, keysLen C.size_t, name *C.char, out **C.uint8_t, outLen *C.size_t) C.int32_t {
	tk, ok1 := input(ticket, ticketLen)
	k, ok2 := input(keys, keysLen)
	defer clear(k)
	if dir == nil || name == nil || !ok1 || !ok2 {
		return refused(out, outLen)
	}
	b, err := joinStart(C.GoString(dir), string(tk), k, C.GoString(name))
	return reply(out, outLen, b, err)
}

//export WritJoinConfirm
func WritJoinConfirm(code *C.char, out **C.uint8_t, outLen *C.size_t) C.int32_t {
	if code == nil {
		return refused(out, outLen)
	}
	b, err := joinConfirm(C.GoString(code))
	return reply(out, outLen, b, err)
}

//export WritJoinCancel
func WritJoinCancel() { joinCancel() }
