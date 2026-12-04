#!/bin/sh
set -eu
qhc=$1
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT HUP INT TERM
[ "$("$qhc" --version)" = 3.0.0 ]
"$qhc" keygen "$d/private.pem" "$d/public.pem"
[ "$(stat -c '%a' "$d/private.pem")" = 600 ]
"$qhc" keygen "$d/wrong.pem" "$d/wrongpub.pem"
printf 'sample\000bytes\n' > "$d/in"
printf 'associated data' > "$d/aad"
"$qhc" encrypt "$d/public.pem" "$d/in" "$d/envelope" "$d/aad"
"$qhc" decrypt "$d/private.pem" "$d/envelope" "$d/out" "$d/aad"
cmp "$d/in" "$d/out"
if "$qhc" decrypt "$d/wrong.pem" "$d/envelope" "$d/fail" "$d/aad"; then exit 1; fi
if "$qhc" decrypt "$d/private.pem" "$d/envelope" "$d/fail"; then exit 1; fi
[ ! -e "$d/fail" ]
if "$qhc" encrypt "$d/public.pem" "$d/in" "$d/out"; then exit 1; fi
cmp "$d/in" "$d/out"
"$qhc" encrypt "$d/public.pem" "$d/in" "$d/empty-aad"
"$qhc" decrypt "$d/private.pem" "$d/empty-aad" "$d/out2"
cmp "$d/in" "$d/out2"
truncate -s 67108864 "$d/max"
"$qhc" encrypt "$d/public.pem" "$d/max" "$d/max.qhc"
"$qhc" decrypt "$d/private.pem" "$d/max.qhc" "$d/max.out"
cmp "$d/max" "$d/max.out"
truncate -s 67108865 "$d/max"
if "$qhc" encrypt "$d/public.pem" "$d/max" "$d/too-big.qhc"; then exit 1; fi
[ ! -e "$d/too-big.qhc" ]
echo 'CLI: PEM, round-trip, AAD, file-output safety, mode and 64 MiB limit passed'
