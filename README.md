# Q-HybridCrypt 3.1

[فارسی](docs/README_FA.md) · [Format and security model](docs/FORMAT.md) · [Language bindings](docs/BINDINGS.md) · [Migration](docs/MIGRATION.md) · [Measurements](docs/PERFORMANCE.md) · [Downloads](https://github.com/mcodersir/Q-HybridCrypt/releases)

Q-HybridCrypt is a C11 library and command-line tool for encrypting files or byte buffers to a recipient's public key. The sender needs the recipient's verified public key. The recipient decrypts with their private key. Typical uses include sharing documents or encrypting small application records without a shared password.

The 3.x series replaces the 2.x Python core. Version 3.1 adds a classical/post-quantum suite and exposes it through a shared library used by Python, Go and Kotlin/JVM.

| Layer | Suite 2 |
|---|---|
| Hybrid key encapsulation | X-Wing as specified in IETF draft -11, combining NIST ML-KEM-768 and X25519 |
| Envelope key | HKDF-SHA-256 |
| Authenticated encryption | AES-256-GCM |

The C core uses OpenSSL for the cryptographic primitives and implements the X-Wing composition and QHC framing. The QHC envelope is project-specific.

## Build and use

On Linux, install a C11 compiler, Make, pkg-config and OpenSSL 3.5+ development files. The OpenSSL default provider must be available. The release workflow packages the Linux x86-64 CLI and libraries.

```sh
# Debian 13
sudo apt install build-essential pkg-config libssl-dev
make
make test
make example
make bench

build/qhc hybrid-keygen private.xsk public.xpk
printf 'My note\n' > note.txt
build/qhc hybrid-encrypt public.xpk note.txt note.qhc
build/qhc hybrid-decrypt private.xsk note.qhc recovered.txt
cmp note.txt recovered.txt
```

Transfer the public key freely after verifying its fingerprint over an authenticated channel using `sha256sum public.xpk`. Protect and back up the 32-byte private seed. The CLI creates it with mode 0600. It is stored unencrypted. `hybrid-public` can recover the public key from the seed. CLI output files are created without overwriting existing paths.

An optional final file argument supplies external associated data (AAD). Both sides supply exactly the same bytes. Messages are limited to 64 MiB and AAD to 64 KiB.

## Integrate

`make` builds `build/libqhybridcrypt.a` and `build/libqhybridcrypt.so`. See [the C header](include/qhybridcrypt.h), [C example](examples/basic.c) and [Python, Go and Kotlin/JVM guide](docs/BINDINGS.md). The suite 2 ABI uses byte buffers. Native output belongs to the caller and must be released with `qhc_free`.

## FAQ

**Do I need a quantum computer?** The library runs on ordinary hardware. ML-KEM is designed to resist known classical and quantum attacks. X25519 adds a classical component.

**What does hybrid mean here?** Suite 2 combines ML-KEM-768 and X25519 to derive a shared secret. It then uses symmetric authenticated encryption for the payload. Suite 1 from 3.0 uses ML-KEM-768 as its sole KEM.

**Does a valid file identify the sender?** Anyone with your public key can produce a valid file. Use a separate authenticated channel or signature if sender identity matters.

**Can I open earlier files?** Use the original `keygen`, `encrypt`, and `decrypt` CLI commands and C API for 3.0 PEM keys and suite 1 envelopes. For 2.x, decrypt with the original v2 tools before re-encrypting with 3.1. See the [migration guide](docs/MIGRATION.md).

**What if the private seed is lost or stolen?** If the seed and backups are lost, recovery is unavailable. A stolen seed lets an attacker decrypt previously collected envelopes addressed to that key.

**What happens if a file is changed?** The authentication check fails and the CLI creates no output. External AAD also has to match. Ciphertexts reveal the exact plaintext length and can be replayed unless the application prevents it.

**Is the library independently audited or FIPS validated?** Independent audit and product certification are still outstanding. The test suite checks the published X-Wing vectors, tampering, malformed input and interoperability. See the [security model](docs/FORMAT.md) before choosing where to deploy it.

**Can I hash application passwords?** The existing C API exposes Argon2id for password records. File encryption uses recipient keys.

MIT licensed. Report vulnerabilities privately to the maintainers.
