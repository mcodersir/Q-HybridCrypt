# Security model, post-quantum rationale and FIPS

[فارسی](SECURITY_FA.md) · [Architecture](ARCHITECTURE.md) · [Format](FORMAT.md)

## What is the threat?

An attacker may capture encrypted records today and keep them for later cryptanalysis. A sufficiently capable quantum computer running Shor's algorithm would threaten the discrete-logarithm assumption behind X25519. This matters when confidentiality must last beyond the deployment lifetime of the recipient's current software and hardware.

ML-KEM relies on module-lattice assumptions believed to resist known classical and quantum attacks. ML-KEM-768 is the middle of the three parameter sets standardized in [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final). QHC runs these operations on conventional CPUs.

## Why keep a classical component?

Post-quantum cryptography adds a newer security assumption. The X-Wing combiner brings ML-KEM-768 and X25519 together in one KEM so that a break in just one component need not expose the shared secret, under the construction's security assumptions. Against a capable quantum attacker, resistance depends on the post-quantum component and the rest of the implementation remaining sound.

QHC follows the [X-Wing draft revision -11](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.html) for the KEM. QHC adds its own HKDF/AES-GCM envelope. An X-Wing implementation can share the KEM construction without reading QHC files.

## Which guarantees apply?

| Property | Behavior |
|---|---|
| Confidentiality for a recipient | Requires an authentic recipient public key, secure randomness and a protected private seed |
| Tamper detection | GCM authenticates the header, payload and optional external AAD |
| Sender identity | Requires an authenticated channel or an application-level signature |
| Exposure of the recipient seed | Past captured envelopes to that public key can be opened |
| Replay and exact length | Repeated envelopes are accepted by the cryptography. Plaintext length is visible from envelope size |
| Local compromise | Malware with access to plaintext, key material or the process falls outside the envelope's protection |
| Production assurance | The released project has automated tests and lacks independent security review |

## FIPS 203 and FIPS 140-3

| Term | Scope | What QHC can say |
|---|---|---|
| **FIPS 203** | Standard defining ML-KEM and its parameter sets | The X-Wing suite calls OpenSSL's ML-KEM-768 implementation |
| **FIPS 140-3** | Validation of a specified cryptographic module and configuration through CMVP | QHC has no module validation or product certification |
| **OpenSSL provider** | Runtime implementation and algorithm configuration | The documented release uses the OpenSSL default provider. Linking against OpenSSL does not make the application FIPS validated |

For validated-module requirements, use the [NIST CMVP registry](https://csrc.nist.gov/Projects/Cryptographic-Module-Validation-Program/Validated-Modules) and the security policy for the exact module and environment. See the [OpenSSL ML-KEM provider documentation](https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/) for provider support and indicator scope.
