# Performance and comparisons

[فارسی](PERFORMANCE_FA.md) · [Architecture](ARCHITECTURE.md)

Two separate experiments compare native APIs and file commands. All numbers are means from one Linux x86-64 VM with AMD EPYC 9V45, GCC 14.2.0 at `-O2`, and OpenSSL 3.5.9. The measurements describe this host and these operations.

## Native APIs: QHC and libsodium

![Mean seal and open latency for one KiB in QHC X-Wing, QHC ML-KEM-768 and libsodium sealed boxes](assets/native-benchmarks.svg)

| Operation pair | Payload | Samples | Seal, µs | Open, µs | Overhead, bytes |
|---|---:|---:|---:|---:|---:|
| QHC X-Wing | 1 KiB | 1,000 | 82.17 | 162.99 | 1,188 |
| QHC ML-KEM-768 | 1 KiB | 1,000 | 23.82 | 34.41 | 1,156 |
| libsodium 1.0.20 sealed box | 1 KiB | 1,000 | 38.55 | 28.55 | 48 |
| QHC X-Wing | 1 MiB | 100 | 221.97 | 321.13 | 1,188 |
| QHC ML-KEM-768 | 1 MiB | 100 | 168.22 | 196.18 | 1,156 |
| libsodium 1.0.20 sealed box | 1 MiB | 100 | 709.60 | 705.04 | 48 |

The [C harness](../tests/bench.c) uses a pre-generated recipient key, no AAD, 20 warm-up iterations and a monotonic timer. It includes output allocation, and excludes key generation, file I/O, output verification and deallocation. Each trial checks recovered bytes outside the timed interval. The comparator allocates its output inside the timed interval, matching the C API's ownership model. QHC expands its compact X-Wing private seed on every open.

The [libsodium sealed box](https://libsodium.gitbook.io/doc/public-key_cryptography/sealed_boxes) performs single-recipient encryption with X25519 and XSalsa20-Poly1305. Its security model is classical. Its 48-byte overhead reflects a different construction and format. The results are neither a general algorithm ranking nor a C-versus-Python comparison.

```sh
make bench
# Optional external comparison. Install libsodium development headers first.
sudo apt install libsodium-dev
make -s bench-compare
```

## File commands: QHC and age

| Command | Payload | Samples | Encrypt, ms | Decrypt, ms | Overhead, bytes |
|---|---:|---:|---:|---:|---:|
| QHC 3.1.0 X-Wing | 1 KiB | 50 | 2.682 | 2.655 | 1,188 |
| age 1.3.1 hybrid recipient | 1 KiB | 50 | 1.749 | 1.717 | 1,659 |
| QHC 3.1.0 X-Wing | 1 MiB | 50 | 4.869 | 3.925 | 1,188 |
| age 1.3.1 hybrid recipient | 1 MiB | 50 | 2.094 | 3.068 | 1,899 |

The [file harness](../tests/bench_cli.sh) generates recipient keys outside timing and runs each CLI in a new process for every operation. Both tools write fresh files in the same temporary directory. Elapsed time includes process startup, key parsing, file I/O and each tool's output behavior. QHC syncs the output file and uses a hard link to publish it. The two formats have different framing and features. Age supports streaming and multiple recipients, while the measured QHC API buffers a single recipient's whole message. The observed overhead for age applies to the measured files and recipient count.

```sh
make
# Put age 1.3.1 and age-keygen on PATH, or supply their absolute paths.
RUNS=50 sh tests/bench_cli.sh
```

See the [age 1.3.1 release](https://github.com/FiloSottile/age/releases/tag/v1.3.1) and [hybrid key documentation](https://github.com/FiloSottile/age/blob/v1.3.1/doc/age-keygen.1.ronn).
