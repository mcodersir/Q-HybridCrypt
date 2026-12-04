// Package qhybridcrypt wraps the C core's X-Wing envelope API through cgo.
package qhybridcrypt

/*
#cgo CFLAGS: -I${SRCDIR}/../../include
#cgo linux LDFLAGS: -L${SRCDIR}/../../build -lqhybridcrypt
#include "qhybridcrypt.h"
*/
import "C"

import (
	"errors"
	"unsafe"
)

func ptr(b []byte) unsafe.Pointer { return unsafe.Pointer(unsafe.SliceData(b)) }

func statusError(status C.qhc_status) error {
	return errors.New(C.GoString(C.qhc_error(status)))
}

// Keygen returns a private seed followed by a public key.
func Keygen() (private, public []byte, err error) {
	private = make([]byte, C.QHC_HYBRID_PRIVATE_SIZE)
	public = make([]byte, C.QHC_HYBRID_PUBLIC_SIZE)
	status := C.qhc_hybrid_keygen(ptr(private), C.size_t(len(private)), ptr(public), C.size_t(len(public)))
	if status != C.QHC_OK {
		return nil, nil, statusError(status)
	}
	return private, public, nil
}

// Seal encrypts message to public; aad may be nil.
func Seal(public, message, aad []byte) ([]byte, error) {
	var out *C.uchar
	var n C.size_t
	status := C.qhc_hybrid_seal(ptr(public), C.size_t(len(public)), ptr(message),
		C.size_t(len(message)), ptr(aad), C.size_t(len(aad)), &out, &n)
	return copyOutput(status, out, n)
}

// Open authenticates envelope and returns its plaintext on success.
func Open(private, envelope, aad []byte) ([]byte, error) {
	var out *C.uchar
	var n C.size_t
	status := C.qhc_hybrid_open(ptr(private), C.size_t(len(private)), ptr(envelope),
		C.size_t(len(envelope)), ptr(aad), C.size_t(len(aad)), &out, &n)
	return copyOutput(status, out, n)
}

func copyOutput(status C.qhc_status, out *C.uchar, n C.size_t) ([]byte, error) {
	if status != C.QHC_OK {
		return nil, statusError(status)
	}
	defer C.qhc_free(unsafe.Pointer(out), n)
	return C.GoBytes(unsafe.Pointer(out), C.int(n)), nil // The C API caps output at 64 MiB + overhead.
}
