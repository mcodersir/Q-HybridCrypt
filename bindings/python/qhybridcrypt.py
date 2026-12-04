"""Python binding to Q-HybridCrypt suite 2 (X-Wing)."""
import ctypes as C
from pathlib import Path


class HybridCrypt:
    """Load a native libqhybridcrypt.so built with OpenSSL 3.5+."""

    def __init__(self, library_path):
        self._lib = C.CDLL(str(Path(library_path).resolve()))
        pair = [C.c_void_p, C.c_size_t] * 2
        data = [C.c_char_p, C.c_size_t] * 3
        output = [C.POINTER(C.c_void_p), C.POINTER(C.c_size_t)]
        for name, args in (
            ("qhc_hybrid_keygen", pair),
            ("qhc_hybrid_seal", data + output),
            ("qhc_hybrid_open", data + output),
        ):
            fn = getattr(self._lib, name)
            fn.argtypes = args
            fn.restype = C.c_int
        self._lib.qhc_free.argtypes = [C.c_void_p, C.c_size_t]
        self._lib.qhc_free.restype = None
        self._lib.qhc_error.argtypes = [C.c_int]
        self._lib.qhc_error.restype = C.c_char_p

    def _check(self, status):
        if status:
            raise ValueError(self._lib.qhc_error(status).decode("ascii"))

    def keygen(self):
        """Return (private seed, public key) as bytes."""
        private = C.create_string_buffer(32)
        public = C.create_string_buffer(1216)
        try:
            self._check(self._lib.qhc_hybrid_keygen(private, 32, public, 1216))
            return private.raw, public.raw
        finally:
            C.memset(private, 0, 32)

    def _call(self, fn, key, data, aad):
        out, length = C.c_void_p(), C.c_size_t()
        self._check(fn(key, len(key), data, len(data), aad, len(aad),
                       C.byref(out), C.byref(length)))
        try:
            return C.string_at(out, length.value)
        finally:
            self._lib.qhc_free(out, length)

    def seal(self, public_key, data, aad=b""):
        return self._call(self._lib.qhc_hybrid_seal, public_key, data, aad)

    def open(self, private_key, envelope, aad=b""):
        return self._call(self._lib.qhc_hybrid_open, private_key, envelope, aad)
