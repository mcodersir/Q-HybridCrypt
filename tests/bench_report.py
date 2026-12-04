"""Summarize CSV recorded by bench --raw or bench_cli.sh."""
import argparse
from collections import defaultdict
import csv
from math import ceil
from statistics import median


def summarize(path):
    with open(path, newline="") as stream:
        reader = csv.DictReader(stream)
        unit = "us" if "seal_us" in reader.fieldnames else "ms"
        grouped = defaultdict(list)
        for row in reader:
            grouped[(row["implementation"], int(row["payload_bytes"]))].append(row)

    for (name, size), rows in grouped.items():
        durations = []
        for op in ("seal", "open"):
            ordered = sorted(float(row[f"{op}_{unit}"]) for row in rows)
            durations.extend((median(ordered), ordered[ceil(0.95 * len(ordered)) - 1]))
        overheads = {int(row["overhead_bytes"]) for row in rows}
        if len(overheads) != 1:
            raise ValueError(f"{name}, {size}: inconsistent output sizes")
        yield (name, size, len(rows), unit, *durations, overheads.pop())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv")
    args = parser.parse_args()
    print("| پیاده‌سازی | بایت ورودی | نمونه | یکا | میانهٔ رمز | p95 رمز | میانهٔ بازکردن | p95 بازکردن | سربار (بایت) |")
    print("|---|---:|---:|---|---:|---:|---:|---:|---:|")
    for name, size, n, unit, sm, sp, om, op, extra in summarize(args.csv):
        print(f"| {name} | {size:,} | {n:,} | {'µs' if unit == 'us' else 'ms'} |"
              f" {sm:.2f} | {sp:.2f} | {om:.2f} | {op:.2f} | {extra:,} |")


if __name__ == "__main__":
    main()
