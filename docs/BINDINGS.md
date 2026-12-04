# Native bindings

Use QHC suite 2 with raw 32-byte private seeds, 1216-byte public keys, and binary envelopes. Each binding calls the same C shared library. Inputs and AAD are binary-safe. The C library authenticates the envelope before publishing plaintext. Each binding copies returned bytes and releases the native buffer. Language-managed copies of private seeds and plaintext remain the caller's responsibility.

On Linux, build the shared library with `make`. For the prebuilt archive, the library is in `build/`. OpenSSL 3.5+ must be available at runtime.

## C11

```sh
make example
```

Use `qhc_hybrid_keygen`, `qhc_hybrid_seal`, `qhc_hybrid_open` and `qhc_free` from [the public header](../include/qhybridcrypt.h). The [example](../examples/basic.c) erases the caller-owned seed after use.

## Python

Python 3 uses `ctypes` from the standard library. Run from the repository root or the extracted prebuilt package.

```sh
export PYTHONPATH="$PWD/bindings/python"
python3 - <<'PY'
from qhybridcrypt import HybridCrypt
qhc = HybridCrypt("build/libqhybridcrypt.so")
private, public = qhc.keygen()
envelope = qhc.seal(public, b"hello", b"record/1")
assert qhc.open(private, envelope, b"record/1") == b"hello"
PY
```

## Go

The Go module uses cgo. On Linux, use Go 1.20+, a C compiler and the native headers. The linker configuration looks for the library in the distribution's `build/` directory. Add that directory to the dynamic loader's search path, or install the shared library into a configured system directory. Import the package from the checked-out module using a local Go module replacement if developing in a separate module.

```go
import qhc "github.com/mcodersir/Q-HybridCrypt/bindings/go"
```

`qhc.Keygen()` returns `(private, public, error)`. Call `qhc.Seal(public, message, aad)` and `qhc.Open(private, envelope, aad)`. Handle errors before using returned bytes.

## Kotlin/JVM

Use 64-bit Linux, a JVM, a Kotlin compiler and JNA 5.17.0. Compile [HybridCrypt.kt](../bindings/kotlin/HybridCrypt.kt) into your project with the JNA JAR on the compile and runtime classpaths.

```kotlin
import qhybridcrypt.HybridCrypt

val qhc = HybridCrypt("build/libqhybridcrypt.so")
val keys = qhc.keygen()
val aad = "record/1".encodeToByteArray()
val box = qhc.seal(keys.publicKey, "hello".encodeToByteArray(), aad)
check(qhc.open(keys.privateKey, box, aad).decodeToString() == "hello")
keys.privateKey.fill(0)
```

## Interoperability test

```sh
JNA_JAR=/absolute/path/to/jna.jar make test-bindings
```

The test uses Python, Go, Kotlin and Java executables on PATH. Override the Go and Kotlin executables with `GO` and `KOTLINC` if needed. The test passes a binary fixture from the C CLI through Python, Go and Kotlin/JVM back to the CLI. Android, Windows and macOS binaries are outside this release's tested support.
