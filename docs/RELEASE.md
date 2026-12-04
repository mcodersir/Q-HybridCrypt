## Q-HybridCrypt 3.0.0

A native C11 rewrite with a reusable static C library and Linux CLI. The v3
envelope uses OpenSSL ML-KEM-768, HKDF-SHA-256 and AES-256-GCM in place of
the v2 custom cascade. The C API also exposes Argon2id password hashing.

- Build: `make`; verify: `make test`; command usage: `build/qhc --help`.
- OpenSSL 3.5+ is required. The prebuilt CLI is for Linux x86-64.
- v3 keys, ciphertext and password records are not compatible with v2.
- Read the README and security limits before use. This release has not been independently audited.
