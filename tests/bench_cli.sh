#!/bin/sh
# Compare single-recipient command-line file operations on GNU/Linux.
set -eu
qhc=${QHC:-build/qhc}
age=${AGE:-age}
age_keygen=${AGE_KEYGEN:-age-keygen}
count=${RUNS:-30}
case $count in ''|*[!0-9]*) exit 2 ;; esac
[ "$count" -gt 0 ]
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT HUP INT TERM
umask 077
"$qhc" hybrid-keygen "$d/qhc-private" "$d/qhc-public"
"$age_keygen" -pq -o "$d/age-private" 2> "$d/age-keygen.log"
"$age_keygen" -y "$d/age-private" > "$d/age-recipient"
recipient=$(cat "$d/age-recipient")
"$qhc" --version >&2
"$age" --version >&2
timed()
{
    start=$(date +%s%N)
    i=1
    while [ "$i" -le "$count" ]; do
        "$@" "$d/samples/$i"
        i=$((i + 1))
    done
    end=$(date +%s%N)
    awk -v delta="$((end - start))" -v n="$count" 'BEGIN {printf "%.3f", delta / n / 1000000}'
}
qhc_seal() { "$qhc" hybrid-encrypt "$d/qhc-public" "$d/msg" "$1"; }
qhc_open() { "$qhc" hybrid-decrypt "$d/qhc-private" "$d/qhc-box" "$1"; }
age_seal() { "$age" -r "$recipient" -o "$1" "$d/msg"; }
age_open() { "$age" -d -i "$d/age-private" -o "$1" "$d/age-box"; }
printf '%s\n' 'implementation,payload_bytes,samples,seal_ms,open_ms,overhead_bytes'
for bytes in ${PAYLOADS:-1024 1048576}; do
    truncate -s "$bytes" "$d/msg"
    for impl in qhc age; do
        "${impl}_seal" "$d/$impl-box"
        "${impl}_open" "$d/warmup"
        cmp "$d/msg" "$d/warmup"
        mkdir "$d/samples"
        enc=$(timed "${impl}_seal")
        rm -r "$d/samples"
        mkdir "$d/samples"
        dec=$(timed "${impl}_open")
        cmp "$d/msg" "$d/samples/$count"
        overhead=$(($(stat -c %s "$d/$impl-box") - bytes))
        printf '%s,%s,%s,%s,%s,%s\n' "$impl" "$bytes" "$count" "$enc" "$dec" "$overhead"
        rm -r "$d/samples"
        rm "$d/$impl-box" "$d/warmup"
    done
done
