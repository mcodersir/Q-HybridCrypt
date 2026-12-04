# Architecture and data flow

[فارسی](ARCHITECTURE_FA.md) · [Overview](../README.md) · [Format](FORMAT.md) · [Security](SECURITY.md)

## Components and trust boundaries

```mermaid
flowchart TD
    APP["Application"] --> ABI["C ABI via C, ctypes, cgo or JNA"]
    CLI["Linux CLI"] --> ABI
    ABI --> ENV["QHC envelope and input validation"]
    ENV --> KEM["X-Wing composition"]
    ENV --> AEAD["HKDF and AES-GCM"]
    KEM --> SSL["OpenSSL EVP and RNG"]
    AEAD --> SSL
```

A caller supplies message bytes, a recipient key and optional context bytes (AAD). The CLI adds file handling and bounded reads. Adapters only transport buffers and status codes across the C ABI. They use the same encryption path and wire format as C callers. OpenSSL handles primitive operations and randomness. QHC defines framing, suite selection, key lengths and output ownership.

| Boundary | Caller owns | QHC owns |
|---|---|---|
| Recipient identity | Verify the public key through a trusted channel | Generate and consume public-key bytes |
| Private-key storage | Backup, filesystem access and lifecycle | Derive the public key and use the seed during opening |
| Associated data | Pick canonical, stable bytes and supply them again | Authenticate them with the envelope |
| Output | Consume only successful output, release C allocations with `qhc_free` | Publish an output buffer only after a successful operation |
| Record semantics | Enforce sender identity, freshness and authorization where required | Verify the GCM tag before delivering plaintext |

## From public key to envelope and back

```mermaid
sequenceDiagram
    participant A as Sender
    participant Q as QHC seal
    participant O as QHC open
    participant B as Recipient
    B-->>A: Verified public key
    A->>Q: Public key, plaintext, AAD
    Note over Q: X-Wing creates shared secret and KEM ciphertext
    Note over Q: HKDF derives key, AES-GCM seals payload
    Q-->>A: Header, ciphertext, tag
    A-->>B: Transfer envelope
    B->>O: Private seed, envelope, same AAD
    Note over O: Parse, decapsulate, derive key, verify tag
    alt Tag valid
        O-->>B: Authenticated plaintext
    else Invalid envelope or authentication failure
        O-->>B: Error, no plaintext buffer
    end
```

1. **Generate.** OpenSSL generates a 32-byte private seed. X-Wing expands it with SHAKE256 to derive ML-KEM-768 and X25519 private components. The concatenated public key is 1,216 bytes.
2. **Encapsulate.** The sender's KEM call produces 1,088 bytes of ML-KEM ciphertext, a 32-byte ephemeral X25519 public key and a 32-byte combined secret. The combined secret stays in memory.
3. **Seal.** HKDF-SHA-256 uses the shared secret, a random salt and a suite-specific label to derive a 256-bit AES key. AES-GCM uses a random nonce. The GCM tag covers the ciphertext and authenticates the fixed header plus any external AAD.
4. **Open.** The recipient checks lengths and the suite identifier, recovers the shared secret using the seed, derives the AES key and checks the tag. QHC keeps provisional plaintext inside the native call and wipes it on failure.
5. **Publish.** The CLI writes successful results to a restricted temporary file, syncs file contents and publishes without overwriting an existing path. The destination directory must support hard links.

![QHC X-Wing envelope showing byte offsets for the suite marker, salt, both KEM components, nonce, ciphertext and tag](assets/envelope.svg)

The image is schematic. Field sizes, ordering, labels and suite 1 details are normative in [the wire format](FORMAT.md).

## Operational checklist

- **Keys.** Exchange the public key and verify its SHA-256 fingerprint independently. Keep the unencrypted 32-byte private seed on protected storage. The CLI creates it with mode 0600. The private key enables public-key recovery.
- **AAD.** Agree on exact bytes before sealing. Store AAD alongside the application record if it is needed for opening. The envelope carries neither the AAD nor its length.
- **On failure.** Confirm the key, suite and AAD. A malformed header, wrong private key, changed ciphertext or unexpected AAD can all prevent opening. A failed operation creates no new plaintext file.
- **Memory.** The API processes a full payload in RAM. The caller owns its input, output copies in managed languages and any plaintext written to disk.
- **Compatibility.** Suite 2 uses `hybrid-*` commands and raw X-Wing keys. Suite 1 uses the PEM-based CLI commands. Readers reject a mismatched suite. Follow [migration](MIGRATION.md) when re-encrypting older data.

## Validation

Tests exercise the three published Appendix C X-Wing vectors, invalid ML-KEM and X25519 inputs, tampering, malformed envelopes, wrong key and AAD, file-output safety, size limits and password records. The cross-language fixture travels C CLI → Python → Go → Kotlin/JVM → C CLI. Run `make test`, `make sanitize` and [the bindings test](BINDINGS.md#interoperability-test).
