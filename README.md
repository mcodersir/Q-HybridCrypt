# Q-HybridCrypt

**Recipient-key encryption for files and byte buffers, with a native C11 core.**

[فارسی](docs/README_FA.md) · [Architecture](docs/ARCHITECTURE.md) · [Security and FIPS](docs/SECURITY.md) · [Wire format](docs/FORMAT.md) · [Language bindings](docs/BINDINGS.md) · [Benchmarks](docs/PERFORMANCE.md) · [Downloads](https://github.com/mcodersir/Q-HybridCrypt/releases)

Q-HybridCrypt lets Alice encrypt a document or application record to Bob's verified public key. Bob opens it with his private key. The same binary format works in the Linux CLI, from C, and through the Python, Go and Kotlin/JVM bindings. Use it where a payload fits in memory and each encrypted object has one recipient.

The default documented workflow uses X-Wing, which combines **ML-KEM-768** and **X25519**. HKDF-SHA-256 derives the payload key, and AES-256-GCM encrypts the data and verifies its integrity. OpenSSL supplies the primitives. [Why post-quantum and hybrid?](docs/SECURITY.md)

## Encrypt a document

Build on Linux with a C11 compiler, Make, pkg-config and OpenSSL 3.5+ development files. The prebuilt archive includes a Linux x86-64 binary and libraries.

```sh
# Debian 13
sudo apt install build-essential pkg-config libssl-dev
make
make test

# Recipient generates the key pair and shares public.xpk.
build/qhc hybrid-keygen private.xsk public.xpk
sha256sum public.xpk

# Sender verifies the fingerprint through a trusted channel, then seals.
printf 'My note\n' > note.txt
build/qhc hybrid-encrypt public.xpk note.txt note.qhc

# Recipient opens the envelope.
build/qhc hybrid-decrypt private.xsk note.qhc recovered.txt
cmp note.txt recovered.txt
```

The optional last argument supplies an associated-data file, such as a record ID. Both sides supply identical bytes. The message limit is 64 MiB and the AAD limit is 64 KiB. See [key handling, usage boundaries and common errors](docs/ARCHITECTURE.md#operational-checklist).

## Where the implementation lives

| Path | Responsibility |
|---|---|
| [src/qhybridcrypt.c](src/qhybridcrypt.c) | Envelope validation, HKDF, AES-GCM, C API and Argon2id |
| [src/xwing.c](src/xwing.c) | X-Wing composition through OpenSSL |
| [src/cli.c](src/cli.c) | Linux command dispatch, bounded input and safe output publication |
| [include/qhybridcrypt.h](include/qhybridcrypt.h) | Public C ABI and buffer ownership |
| [bindings/](bindings/) | Native adapters for Python, Go and Kotlin/JVM |

`make` builds `libqhybridcrypt.a`, `libqhybridcrypt.so` and `qhc`. Python applications call the compiled library through `ctypes`. The core and CLI build and run without a Python runtime.

## FAQ

| Question | Answer |
|---|---|
| Why “quantum”? | The public-key layer is designed to address attackers who record data today and may gain a capable quantum computer later. It runs on ordinary hardware. |
| Does opening a file verify who sent it? | Successful authentication checks the envelope and AAD. Anyone with the recipient's public key can create a valid envelope. |
| What if a key is lost? | A recipient who loses the private seed and its backups loses access. Someone who steals the seed can open previously captured envelopes to that key. |
| How can I recover the public key? | Run `build/qhc hybrid-public private.xsk public.xpk` with a fresh output path. |
| What about old files? | The original PEM-based `encrypt` and `decrypt` commands handle suite 1. See [migration](docs/MIGRATION.md) for v2. |
| Is the project FIPS validated? | FIPS 203 specifies ML-KEM. Q-HybridCrypt lacks a FIPS 140-3 validation and an independent audit. See the [security model](docs/SECURITY.md). |
| Can I use it as an encrypted disk, backup format, or messenger? | The current API is an in-memory, single-recipient envelope. Storage layout, large-file streaming, replay prevention and sender identity belong to the surrounding application. |

MIT licensed. Report vulnerabilities privately to the maintainers.
