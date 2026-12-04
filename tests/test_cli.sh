#!/bin/sh
set -eu
qhc=$1
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT HUP INT TERM
[ "$("$qhc" --version)" = 3.3.0 ]
"$qhc" keygen "$d/private.pem" "$d/public.pem"
[ "${OS:-}" = Windows_NT ] || [ "$(stat -c '%a' "$d/private.pem")" = 600 ]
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
"$qhc" hybrid-keygen "$d/private.xsk" "$d/public.xpk"
[ "${OS:-}" = Windows_NT ] || [ "$(stat -c '%a' "$d/private.xsk")" = 600 ]
"$qhc" hybrid-public "$d/private.xsk" "$d/recovered.xpk"
cmp "$d/public.xpk" "$d/recovered.xpk"
"$qhc" hybrid-encrypt "$d/public.xpk" "$d/in" "$d/hybrid" "$d/aad"
"$qhc" hybrid-decrypt "$d/private.xsk" "$d/hybrid" "$d/recovered" "$d/aad"
cmp "$d/in" "$d/recovered"
if "$qhc" hybrid-decrypt "$d/private.xsk" "$d/hybrid" "$d/fail"; then exit 1; fi
if "$qhc" hybrid-decrypt "$d/private.xsk" "$d/envelope" "$d/fail" "$d/aad"; then exit 1; fi
if "$qhc" decrypt "$d/private.pem" "$d/hybrid" "$d/fail" "$d/aad"; then exit 1; fi
[ ! -e "$d/fail" ]
echo 'CLI: X-Wing round-trip, public-key recovery, AAD and suite separation passed'
truncate -s 67108864 "$d/max"
"$qhc" hybrid-encrypt "$d/public.xpk" "$d/max" "$d/hybrid-max"
"$qhc" hybrid-decrypt "$d/private.xsk" "$d/hybrid-max" "$d/hybrid-max.out"
cmp "$d/max" "$d/hybrid-max.out"
truncate -s 67108865 "$d/max"
if "$qhc" hybrid-encrypt "$d/public.xpk" "$d/max" "$d/hybrid-too-big"; then exit 1; fi
[ ! -e "$d/hybrid-too-big" ]
echo 'CLI: X-Wing 64 MiB round-trip and over-limit rejection passed'
id=550e8400-e29b-41d4-a716-446655440000
# This local fixture is software-generated test data, not a QKD key.
printf '%s' '0123456789abcdef0123456789abcdef' > "$d/qkd"
printf '%s' '1123456789abcdef0123456789abcdef' > "$d/wrong-qkd"
"$qhc" qkd-encrypt "$d/public.xpk" "$d/in" "$d/quantum" - "$id" "$d/aad" < "$d/qkd"
[ "$("$qhc" qkd-keyid "$d/quantum" | tr -d '\r')" = "$id" ]
"$qhc" qkd-decrypt "$d/private.xsk" "$d/quantum" "$d/quantum.out" "$d/qkd" "$d/aad"
cmp "$d/in" "$d/quantum.out"
if "$qhc" qkd-decrypt "$d/private.xsk" "$d/quantum" "$d/fail" "$d/wrong-qkd" "$d/aad"; then exit 1; fi
if "$qhc" qkd-decrypt "$d/private.xsk" "$d/hybrid" "$d/fail" "$d/qkd" "$d/aad"; then exit 1; fi
if "$qhc" hybrid-decrypt "$d/private.xsk" "$d/quantum" "$d/fail" "$d/aad"; then exit 1; fi
if "$qhc" qkd-encrypt "$d/public.xpk" "$d/in" "$d/fail" "$d/qkd" bad-id; then exit 1; fi
if "$qhc" qkd-decrypt "$d/private.xsk" "$d/quantum" "$d/fail" - "$d/aad" < /dev/null; then exit 1; fi
if "$qhc" qkd-decrypt "$d/private.xsk" "$d/quantum" "$d/fail" "$d/qkd"; then exit 1; fi
printf '\000' | dd of="$d/quantum" bs=1 seek=1160 conv=notrunc 2>/dev/null
if "$qhc" qkd-decrypt "$d/private.xsk" "$d/quantum" "$d/fail" "$d/qkd" "$d/aad"; then exit 1; fi
[ ! -e "$d/fail" ]
echo 'CLI: QKD key file, binary stdin, UUID, tampering and suite isolation passed'
