"""Single-recipient file comparison; output one CSV row per verified trial."""
import csv
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from time import perf_counter_ns


def invoke(*args, capture=False):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE if capture else subprocess.DEVNULL)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


def timed(args):
    start = perf_counter_ns()
    invoke(*args)
    return (perf_counter_ns() - start) / 1e6


def main():
    qhc = os.environ.get("QHC", "build/qhc")
    age = os.environ.get("AGE", "age")
    age_keygen = os.environ.get("AGE_KEYGEN", "age-keygen")
    runs = int(os.environ.get("RUNS", 30))
    sizes = [int(x) for x in os.environ.get("PAYLOADS", "1024 1048576 67108864").split()]
    if runs < 1 or not sizes or any(n < 1 or n > 67108864 for n in sizes):
        raise SystemExit("RUNS must be positive and PAYLOADS must be within QHC file limits")

    for binary in (qhc, age):
        print(invoke(binary, "--version", capture=True).stdout.decode().strip(), file=sys.stderr)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        priv, pub, ident = (root / name for name in ("qhc-private", "qhc-public", "age-private"))
        invoke(qhc, "hybrid-keygen", priv, pub)
        with (root / "age-keygen.log").open("wb") as log:
            subprocess.run([age_keygen, "-pq", "-o", ident], check=True, stderr=log)
        recipient = invoke(age_keygen, "-y", ident, capture=True).stdout.decode().strip()
        plain, box, output = (root / name for name in ("input", "envelope", "output"))
        commands = (
            ("QHC X-Wing", (qhc, "hybrid-encrypt", pub, plain, box),
             (qhc, "hybrid-decrypt", priv, box, output)),
            ("age hybrid", (age, "-r", recipient, "-o", box, plain),
             (age, "-d", "-i", ident, "-o", output, box)),
        )
        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow(("implementation", "payload_bytes", "sample", "seal_ms", "open_ms", "overhead_bytes"))
        for size in sizes:
            # Write actual bytes rather than a sparse file. Neither format compresses this input.
            with plain.open("wb") as stream:
                block = b"\x5a" * 1048576
                for offset in range(0, size, len(block)):
                    stream.write(block[:min(len(block), size - offset)])
                stream.flush()
                os.fsync(stream.fileno())
            expected = digest(plain)
            for i in range(-2, runs):
                order = commands if i % 2 == 0 else commands[::-1]
                for label, seal, open_file in order:
                    seal_ms = timed(seal)
                    open_ms = timed(open_file)
                    if digest(output) != expected:
                        raise ValueError(f"{label} failed round-trip at {size} bytes")
                    if i >= 0:
                        writer.writerow((label, size, i + 1, f"{seal_ms:.6f}", f"{open_ms:.6f}",
                                         box.stat().st_size - size))
                    box.unlink()
                    output.unlink()


if __name__ == "__main__":
    main()
