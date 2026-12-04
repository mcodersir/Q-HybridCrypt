# Q-HybridCrypt 3.0.0

[راهنمای فارسی و پرسش‌های متداول](docs/README_FA.md) · [Wire format and security model](docs/FORMAT.md) · [Migrating from v2](docs/MIGRATION.md) · [Performance](docs/PERFORMANCE.md)

Q-HybridCrypt encrypts a file or a byte buffer to a recipient's public key. Only the matching private key should decrypt it. v3 rewrites the core in C11 and delegates all cryptographic primitives to OpenSSL. No Python runtime is needed.

| Task | What v3 uses |
|---|---|
| Establish a fresh secret for a recipient | ML-KEM-768 ([NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) |
| Derive the encryption key | HKDF-SHA-256 |
| Encrypt and authenticate data | AES-256-GCM |
| Hash and verify passwords (C API) | Argon2id, 64 MiB, 3 passes, 1 lane |

“Hybrid” means public-key key encapsulation plus symmetric encryption. It does **not** mean a classical/PQ dual-KEM, sender authentication, or an independently certified implementation.

## Build and use

Requirements: a C11 compiler, Make, pkg-config, and OpenSSL **3.5+ development files** with the default provider available. The included CLI targets Linux/POSIX. The current prebuilt download is for Linux x86-64 with a compatible OpenSSL 3.5+ runtime; build from source otherwise.

```bash
# Debian 13
sudo apt install build-essential pkg-config libssl-dev

make
make test
make example
make bench

# Optional system-wide install:
sudo make install
```

```bash
build/qhc keygen private.pem public.pem
printf 'My note\n' > note.txt
build/qhc encrypt public.pem note.txt note.qhc
build/qhc decrypt private.pem note.qhc recovered.txt
cmp note.txt recovered.txt
```

The optional last argument for encrypt and decrypt is a file of associated data (AAD). Its bytes must match exactly on both sides. AAD is not stored in the ciphertext. The CLI will not overwrite existing output. Keep the unencrypted private PEM protected (created with mode 0600 on Linux).

## Use from C

```bash
cc -std=c11 -Iinclude examples/basic.c build/libqhybridcrypt.a \
  $(pkg-config --cflags --libs libcrypto) -o qhc-example
./qhc-example
```

See [the public header](include/qhybridcrypt.h) and [full example](examples/basic.c). The four main calls are `qhc_keygen`, `qhc_seal`, `qhc_open`, and `qhc_free`. Call `EVP_PKEY_free` for keys. Free returned buffers with `qhc_free(buffer, length)`. The encryption functions accept up to 64 MiB per message and 64 KiB of AAD; this is not a streaming implementation.

## FAQ

**What problem does it solve?** Send a file to someone without sharing a password. Encrypt it with their public key; they decrypt it with their private key. Verify the public key's fingerprint over a trusted channel first.

**Do I need a quantum computer?** No. ML-KEM runs on ordinary hardware and is designed to resist known classical and quantum attacks.

**Does a valid file prove who sent it?** No. Anyone with the recipient's public key can encrypt to that recipient. Use a separate authenticated channel or signature if sender identity matters.

**Can v3 open v2 files or use v2 keys?** No. Keys, ciphertext and password records changed. Keep a working v2 environment to decrypt old files, then re-encrypt with a new v3 key. The v2 Python compatibility and migration SDK are not part of v3.

**Can I lose access if I lose the private key?** Yes. Keep a secure backup. A stolen recipient key can also open previously collected ciphertext. There is no forward secrecy for stored ciphertext.

**Is v3 audited or FIPS-validated?** No. ML-KEM is standardized, but that does not validate this product or its envelope. Treat v3 as unaudited; get an independent review before high-stakes production use.

**Why not three encryption layers?** One standard authenticated cipher makes this protocol easier to reason about and test. Implementing more layers by hand does not itself demonstrate stronger security.

MIT licensed. Report vulnerabilities privately to the maintainers, not in a public issue.
