## Q-HybridCrypt 3.1.0

- C11 core with X-Wing (ML-KEM-768 plus X25519), HKDF-SHA-256 and AES-256-GCM for suite 2.
- Linux x86-64 CLI, static and shared libraries, and Python, Go and Kotlin/JVM binding source.
- English and Persian quick starts and FAQ, wire-format specification and migration guide.
- Existing suite 1 keys, envelopes and C API remain available.
- Release tests include the three IETF X-Wing draft -11 vectors, ASan/UBSan, tampering tests and cross-language interoperability.

Install OpenSSL 3.5+ for the default provider. Download the source or Linux x86-64
archive and verify it with `sha256sum -c SHA256SUMS.txt`. Extract the archive and
run `build/qhc --help`. The library and envelope are unaudited.
