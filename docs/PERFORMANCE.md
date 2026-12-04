# Performance snapshot

Measured on one Linux x86-64 cloud VM (AMD EPYC 9V74, GCC 14.2.0, OpenSSL
3.5.9, CPython 3.12.16 for v2). These are in-memory operation averages
after a warm-up. Key generation, file I/O and password hashing are excluded.

| Payload | Version | Samples | Encrypt | Decrypt |
|---|---|---:|---:|---:|
| 1 KiB | v2 Python (`ee07b89`) | 30 | 28.86 ms | 28.62 ms |
| 1 KiB | v3 C | 1000 | 41.04 µs | 58.94 µs |
| 1 MiB | v3 C | 100 | 296.88 µs | 344.95 µs |

For 1 KiB, this observed about 700× faster encryption and 485× faster
decryption end-to-end. This is **not** an isolated C-versus-Python comparison:
v2 and v3 use different primitives, constructions, and implementations. It is
not an assurance about other machines or payload sizes. Run `make bench` to
measure v3 on your own system.

To repeat the 1 KiB legacy test in a separate v2 checkout:

```python
from statistics import mean
from time import perf_counter
from qhybridcrypt import QHybridCrypt

q = QHybridCrypt()
pub, pri = q.generate_keypair()
data = bytes(1024)
samples = []
for i in range(31):
    t = perf_counter()
    ct = q.encrypt(data, pub)
    u = perf_counter()
    result = q.decrypt(ct, pri)
    v = perf_counter()
    assert result == data
    if i:
        samples.append((u - t, v - u))
print([mean(column) * 1e6 for column in zip(*samples)])
```

## Comparing suite 1 and suite 2 in 3.1.0

A Linux x86-64 run with GCC 14.2.0 and OpenSSL 3.5.9 gave the following
in-memory means. Both suites use the same build and payloads.

| Payload | Suite | Samples | Encrypt | Decrypt |
|---|---|---:|---:|---:|
| 1 KiB | ML-KEM-768 (suite 1) | 1000 | 24.15 µs | 34.86 µs |
| 1 KiB | X-Wing (suite 2) | 1000 | 82.48 µs | 161.31 µs |
| 1 MiB | ML-KEM-768 (suite 1) | 100 | 171.92 µs | 207.02 µs |
| 1 MiB | X-Wing (suite 2) | 100 | 224.25 µs | 327.75 µs |

Suite 2 performs X25519 and SHA3 in addition to ML-KEM. It also expands the
private seed during every open. Run `make bench` to measure both suites on
your own system.
