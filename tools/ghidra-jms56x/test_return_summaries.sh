#!/bin/sh
# Owner-local verified W2 and raw P-code from test_context_flow.sh.
# Never publish original bytes, P-code, vector rows or generated project files.
set -eu
[ "$#" -eq 7 ] || { echo "usage: sh test_return_summaries.sh GHIDRA W2_B0 W2_B1 PCODE_B0 PCODE_B1 PINNED_NATIVE_CORE NEW_PRIVATE_OUT" >&2; exit 2; }
G=$(cd "$1" && pwd); C0=$(realpath "$2"); C1=$(realpath "$3"); P0=$(realpath "$4"); P1=$(realpath "$5"); N=$(cd "$6" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
umask 077; mkdir "$7"; T=$(cd "$7" && pwd); mkdir "$T/projects"
for f in "$C0" "$C1"; do printf '%s  %s\n' 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54 "$f" | sha256sum -c -; done
cmp "$C0" "$C1"; cmp "$P0" "$P1"
for pair in "cpu.c 8dc268fc2a5c853750e9e5de985917524183c73a" "cpu.h a0d03050ea4bd63bd9ab0afe9a46ecea8a2702ca" "w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8"; do
 set -- $pair; test "$(git hash-object "$N/$1")" = "$2"
done
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" "$N/cpu.c" "$D/native_return_replay.c" -o "$T/native"
python3 "$D/install_alu_profiles.py" "$G"
export GHIDRA_HEADLESS_MAXMEM=768M
headless(){
 name=$1; input=$2; marker=$3; shift 3
 "$G/support/analyzeHeadless" "$T/projects" "$name" -import "$input" -loader BinaryLoader \
  -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default -noanalysis -max-cpu 1 \
  -scriptPath "$D" -postScript "$@" -deleteProject >"$T/$name.log" 2>&1
 grep -F "$marker" "$T/$name.log"
 grep -q 'REPORT: Import succeeded' "$T/$name.log"
}
python3 "$D/test_return_flow.py" "$T/fixture.bin"
headless fixture "$T/fixture.bin" 'FLOW_PCODE_EXPORT_PASS visited=42 bytes=89 ops=388 edges=43 conflicts=0 unresolved=1' ExportFlowPcode.java "$T/fixture-export" fixture
python3 "$D/test_return_flow.py" "$T/fixture.bin" --export "$T/fixture-export/pcode.tsv"
for b in 0 1; do
 if [ "$b" = 0 ]; then C=$C0; P=$P0; else C=$C1; P=$P1; fi
 python3 "$D/leaf_returns.py" "$C" "$P" "$T/leaf-b$b"
 python3 "$D/leaf_return_vectors.py" "$C" "$P" "$T/leaf-vectors-b$b.tsv"
 headless "leaf-replay-b$b" "$C" 'LEAF_REPLAY_PASS cases=1264 targets=41 checks=336229 steps=6632' LeafReturnReplay.java "$T/leaf-vectors-b$b.tsv"
 python3 "$D/nested_returns.py" "$C" "$P" "$T/nested-b$b"
 python3 "$D/leaf_return_vectors.py" "$C" "$P" "$T/nested-vectors-b$b.tsv" --nested
 headless "nested-replay-b$b" "$C" 'LEAF_REPLAY_PASS cases=1272 targets=42 checks=338357 steps=6724' LeafReturnReplay.java "$T/nested-vectors-b$b.tsv"
 "$T/native" "$C" "$T/nested-vectors-b$b.tsv" >"$T/native-b$b.log"
 grep -F 'NATIVE_RETURN_MASK_PASS cases=1272 targets=42 checks=334536 steps=6724 strict_sfr_traps=0 total=1272' "$T/native-b$b.log"
done
for mode in leaf nested; do diff -r "$T/$mode-b0" "$T/$mode-b1"; cmp "$T/$mode-vectors-b0.tsv" "$T/$mode-vectors-b1.tsv"; done
cmp "$T/native-b0.log" "$T/native-b1.log"
echo RETURN_SUMMARIES_FULL_PASS
