# v3 wire format and security model

QHC suite 1 is a project-specific envelope. It is not a standard HPKE wire format. There is no implicit downgrade or fallback to v2.

| Offset | Bytes | Value |
|---:|---:|---|
| 0 | 8 | `51 48 43 03 01 00 00 00` |
| 8 | 32 | Random HKDF salt |
| 40 | 1088 | ML-KEM-768 encapsulation ciphertext |
| 1128 | 12 | Random AES-GCM nonce |
| 1140 | variable | AES-256-GCM ciphertext, same size as plaintext |
| end minus 16 | 16 | AES-GCM authentication tag |

The ML-KEM-768 sender uses the recipient public key and creates a 32-byte shared secret. The receiver decapsulates using the matching private key. Derive a 32-byte AES key with HKDF-SHA-256 in extract-and-expand mode, using the envelope salt and the exact ASCII info string `Q-HybridCrypt v3 suite 1 / AEAD key` (no NUL). The GCM associated data is the fixed 1140-byte header followed by the caller's optional external AAD. Use the nonce in the header. A decrypting caller must not act on plaintext until authentication succeeds. Envelope size is 1156 bytes plus plaintext size, and the ciphertext leaks the exact plaintext size. The C API accepts 64 MiB of plaintext and 64 KiB of associated data at most.

Keys are OpenSSL ML-KEM-768 keys. The CLI serializes public keys as SPKI PEM and private keys as unencrypted PKCS#8 PEM. Authenticate public keys out of band. For example, compare the SHA-256 digest of the DER SubjectPublicKeyInfo over an already trusted channel:

```sh
openssl pkey -pubin -in public.pem -outform DER | openssl dgst -sha256
```

The v3 Argon2id password record is 52 bytes: header `51 50 03 01`, 16-byte randomly generated salt, then 32-byte digest. It uses Argon2id v0x13, 65536 KiB, 3 iterations, 1 lane, no additional data or secret. It is not a PHC-encoded string. Use rate limiting and explicit concurrency limits on servers. Caller-supplied password buffers are not erased by the library.

## Limits

This design does not authenticate the sender, hide message length, prevent replay, or offer forward secrecy against compromise of the static recipient private key. Control those risks at the application layer. The Linux CLI uses an output directory that supports hard links so it can publish without overwriting an existing file. A process or machine crash can leave a restricted temporary file; use a trusted destination directory. The design has not been independently audited and is not FIPS validated.
