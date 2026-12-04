#!/bin/sh
# Exact original W2 and pinned native core, private output, ALU profile installed.
set -eu
[ "$#" -eq 4 ] || { echo "usage: sh test_w2_selector_cross_engine.sh GHIDRA W2_CODE NATIVE_CORE NEW_PRIVATE_OUT" >&2; exit 2; }
G=$(cd "$1" && pwd); C=$(realpath "$2"); N=$(cd "$3" && pwd); D=$(cd "$(dirname "$0")" && pwd)
umask 077; mkdir "$4"; T=$(cd "$4" && pwd); mkdir "$T/projects"
printf '%s  %s\n' 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54 "$C" | sha256sum -c -
for pair in "cpu.c 2e889be8ac81c5e39ccd64c0419969c8df880c6d" "cpu.h 4bd4e7bcd6e033c8ea8e174bd6c8dc0fc1cea169" "w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8"; do
 set -- $pair; test "$(git hash-object "$N/$1")" = "$2"
done
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" "$N/cpu.c" "$D/native_w2_selector_replay.c" -o "$T/native"
"$T/native" "$C" "$T/native.tsv"
"$T/native" "$C" "$T/native-repeat.tsv"
cmp "$T/native.tsv" "$T/native-repeat.tsv"
export GHIDRA_HEADLESS_MAXMEM=768M
"$G/support/analyzeHeadless" "$T/projects" selector-replay -import "$C" -loader BinaryLoader \
 -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default -noanalysis -max-cpu 1 -scriptPath "$D" \
 -postScript W2SelectorReplay.java "$T/ghidra.tsv" -deleteProject >"$T/ghidra.log" 2>&1
grep 'W2_SELECTOR_GHIDRA_PASS cases=544 steps=136072 code=23250 xdata=416 uart=832' "$T/ghidra.log"
grep 'REPORT: Import succeeded' "$T/ghidra.log"
cmp "$T/native.tsv" "$T/ghidra.tsv"
printf '%s  %s\n' 0465fd7a22dce1db1dae8d690b5b90eabcec0babe0c94a9902ca4faea4fa722f "$T/ghidra.tsv" | sha256sum -c -
echo W2_SELECTOR_CROSS_ENGINE_PASS
