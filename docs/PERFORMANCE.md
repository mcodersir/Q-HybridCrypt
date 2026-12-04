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
