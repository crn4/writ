//go:build android

package main

/*
#include <jni.h>
#include <stdlib.h>

static jbyteArray writ_bytes(JNIEnv *env, const void *p, jsize n) {
	jbyteArray a = (*env)->NewByteArray(env, n);
	if (a != NULL && n > 0) (*env)->SetByteArrayRegion(env, a, 0, n, (const jbyte *)p);
	return a;
}
static jsize writ_len(JNIEnv *env, jbyteArray a) { return a == NULL ? 0 : (*env)->GetArrayLength(env, a); }
static void writ_copy(JNIEnv *env, jbyteArray a, jsize n, void *dst) { (*env)->GetByteArrayRegion(env, a, 0, n, (jbyte *)dst); }
static void writ_throw(JNIEnv *env, const char *msg) {
	jclass c = (*env)->FindClass(env, "java/lang/IllegalStateException");
	if (c != NULL) (*env)->ThrowNew(env, c, msg);
}
*/
import "C"

import (
	"errors"
	"strings"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/crn4/writ/agent/mobile/bridge"
	"github.com/crn4/writ/invite"
)

const maxInput = 4 << 20

var errInput = errors.New("writ: an argument is missing or too long")

func main() {}

func bytesOf(env *C.JNIEnv, a C.jbyteArray) ([]byte, bool) {
	n := C.writ_len(env, a)
	if n < 0 || n > maxInput {
		return nil, false
	}
	if n == 0 {
		return nil, true
	}
	b := make([]byte, int(n))
	C.writ_copy(env, a, n, unsafe.Pointer(&b[0]))
	return b, true
}

func stringOf(env *C.JNIEnv, a C.jbyteArray) (string, bool) {
	b, ok := bytesOf(env, a)
	return string(b), ok && utf8.Valid(b)
}

func throw(env *C.JNIEnv, err error) {
	msg := C.CString(modifiedUTF8(err.Error()))
	defer C.free(unsafe.Pointer(msg))
	C.writ_throw(env, msg)
}

func bytesOut(env *C.JNIEnv, b []byte, err error) C.jbyteArray {
	defer clear(b)
	if err != nil {
		throw(env, err)
		return 0
	}
	if len(b) == 0 {
		return C.writ_bytes(env, nil, 0)
	}
	return C.writ_bytes(env, unsafe.Pointer(&b[0]), C.jsize(len(b)))
}

func done(env *C.JNIEnv, err error) {
	if err != nil {
		throw(env, err)
	}
}

//export Java_de_klementev_writ_Core_keys
func Java_de_klementev_writ_Core_keys(env *C.JNIEnv, cls C.jclass) C.jbyteArray {
	b, err := bridge.Keys()
	return bytesOut(env, b, err)
}

//export Java_de_klementev_writ_Core_inspect
func Java_de_klementev_writ_Core_inspect(env *C.JNIEnv, cls C.jclass, pkg, keys C.jbyteArray) C.jbyteArray {
	n, ok1 := bytesOf(env, pkg)
	k, ok2 := bytesOf(env, keys)
	defer clear(k)
	if !ok1 || !ok2 {
		return bytesOut(env, nil, errInput)
	}
	b, err := bridge.Inspect(n, k)
	return bytesOut(env, b, err)
}

//export Java_de_klementev_writ_Core_start
func Java_de_klementev_writ_Core_start(env *C.JNIEnv, cls C.jclass, dir C.jbyteArray, pkg, keys C.jbyteArray, fd C.jint) {
	d, ok0 := stringOf(env, dir)
	n, ok1 := bytesOf(env, pkg)
	k, ok2 := bytesOf(env, keys)
	defer clear(k)
	if !ok0 || d == "" || !ok1 || !ok2 {
		closeFD(int(fd))
		done(env, errInput)
		return
	}
	done(env, startFD(d, n, k, int(fd)))
}

//export Java_de_klementev_writ_Core_stop
func Java_de_klementev_writ_Core_stop(env *C.JNIEnv, cls C.jclass) { bridge.Stop() }

//export Java_de_klementev_writ_Core_reset
func Java_de_klementev_writ_Core_reset(env *C.JNIEnv, cls C.jclass, dir C.jbyteArray) {
	d, ok := stringOf(env, dir)
	if !ok || d == "" {
		done(env, errInput)
		return
	}
	done(env, bridge.Reset(d))
}

//export Java_de_klementev_writ_Core_wake
func Java_de_klementev_writ_Core_wake(env *C.JNIEnv, cls C.jclass) { bridge.Wake() }

//export Java_de_klementev_writ_Core_pathChanged
func Java_de_klementev_writ_Core_pathChanged(env *C.JNIEnv, cls C.jclass) { bridge.PathChanged() }

//export Java_de_klementev_writ_Core_waitChange
func Java_de_klementev_writ_Core_waitChange(env *C.JNIEnv, cls C.jclass, after C.jlong, ms C.jint) C.jlong {
	return C.jlong(bridge.WaitChange(uint64(after), time.Duration(ms)*time.Millisecond))
}

//export Java_de_klementev_writ_Core_reload
func Java_de_klementev_writ_Core_reload(env *C.JNIEnv, cls C.jclass) { done(env, bridge.Reload()) }

//export Java_de_klementev_writ_Core_status
func Java_de_klementev_writ_Core_status(env *C.JNIEnv, cls C.jclass) C.jbyteArray {
	b, err := bridge.Status()
	return bytesOut(env, b, err)
}

//export Java_de_klementev_writ_Core_joinStart
func Java_de_klementev_writ_Core_joinStart(env *C.JNIEnv, cls C.jclass, dir C.jbyteArray, ticket C.jbyteArray, keys C.jbyteArray, name C.jbyteArray) C.jbyteArray {
	d, ok0 := stringOf(env, dir)
	tk, ok1 := stringOf(env, ticket)
	k, ok2 := bytesOf(env, keys)
	nm, ok3 := stringOf(env, name)
	defer clear(k)
	if !ok0 || d == "" || !ok1 || !ok2 || !ok3 {
		return bytesOut(env, nil, errInput)
	}
	b, err := bridge.JoinStart(d, tk, k, nm, invite.Android)
	return bytesOut(env, b, err)
}

//export Java_de_klementev_writ_Core_joinConfirm
func Java_de_klementev_writ_Core_joinConfirm(env *C.JNIEnv, cls C.jclass, code C.jbyteArray) C.jbyteArray {
	c, ok := stringOf(env, code)
	if !ok {
		return bytesOut(env, nil, errInput)
	}
	b, err := bridge.JoinConfirm(c)
	return bytesOut(env, b, err)
}

//export Java_de_klementev_writ_Core_joinCancel
func Java_de_klementev_writ_Core_joinCancel(env *C.JNIEnv, cls C.jclass) { bridge.JoinCancel() }

//export Java_de_klementev_writ_Core_systemDNS
func Java_de_klementev_writ_Core_systemDNS(env *C.JNIEnv, cls C.jclass, list C.jbyteArray) {
	s, ok := stringOf(env, list)
	if !ok {
		done(env, errInput)
		return
	}
	bridge.SystemDNS(strings.Fields(s))
}
