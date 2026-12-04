#!/bin/sh
set -eu
build=$(realpath "$1")
qhc="$build/qhc"
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT HUP INT TERM
umask 077
export LD_LIBRARY_PATH="$build${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$(pwd)/bindings/python"
export QHC_TEST_DIR="$d"
printf 'sample\000bytes\n' > "$d/msg"
printf 'associated\000data' > "$d/aad"
"$qhc" hybrid-keygen "$d/cli.xsk" "$d/cli.xpk"
"$qhc" hybrid-encrypt "$d/cli.xpk" "$d/msg" "$d/cli.box" "$d/aad"
python3 tests/test_python.py "$d" "$build/libqhybridcrypt.so"
(cd bindings/go && "${GO:-go}" test -count=1 -v)
"${KOTLINC:-kotlinc}" -cp "$JNA_JAR" bindings/kotlin/HybridCrypt.kt tests/TestKotlin.kt \
    -include-runtime -d "$d/kotlin-tests.jar"
java -cp "$d/kotlin-tests.jar:$JNA_JAR" TestKotlinKt "$d" "$build/libqhybridcrypt.so"
"$qhc" hybrid-decrypt "$d/kotlin.xsk" "$d/kotlin.box" "$d/out" "$d/aad"
cmp "$d/msg" "$d/out"
echo 'Interop: C CLI -> Python -> Go -> Kotlin/JVM -> C CLI passed'
