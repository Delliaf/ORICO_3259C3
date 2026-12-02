#!/bin/sh
# Owner-local W1 regression. No original bytes, exports, vectors or projects
# may be committed or published. Prior W2 scripts remain unchanged.
set -eu
[ "$#" -eq 6 ] || { echo "usage: sh test_w1_flow.sh GHIDRA OWNER_SPI_ZIP PINNED_E0_ROOT W01_EVIDENCE PINNED_NATIVE_CORE NEW_PRIVATE_OUT" >&2; exit 2; }
G=$(cd "$1" && pwd); SPI=$(realpath "$2"); E=$(cd "$3" && pwd); EV=$(cd "$4" && pwd); N=$(cd "$5" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
umask 077; mkdir "$6"; T=$(cd "$6" && pwd); mkdir "$T/projects"
for pair in "cpu.c 644857e05b9f4de19baa30c3e4c9e7067a3e01bd" "cpu.h 050c0b70ae1b070820f5f8c2cc1039dda281e6a9" "w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8"; do
 set -- $pair; test "$(git hash-object "$N/$1")" = "$2"
done
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" "$N/cpu.c" "$D/native_w1_return_replay.c" -o "$T/native"
python3 "$D/install_alu_profiles.py" "$G"
export GHIDRA_HEADLESS_MAXMEM=768M
headless(){
 name=$1; input=$2; marker=$3; shift 3
 "$G/support/analyzeHeadless" "$T/projects" "$name" -import "$input" -loader BinaryLoader \
  -processor 8051:BE:16:JMS56x-W1-alu-experimental -cspec default -noanalysis -max-cpu 1 \
  -scriptPath "$D" -postScript "$@" -deleteProject >"$T/$name.log" 2>&1
 grep -F "$marker" "$T/$name.log"
 grep -q 'REPORT: Import succeeded' "$T/$name.log"
}
for b in 0 1; do
 R="$T/b${b}w1"
 python3 "$D/code_context.py" "$SPI" --emulator-root "$E" --ghidra "$G" --out "$R" --bank "$b" --window 1 --profile jms56x-w1-alu --prepare-only
 C="$R/segment-0.bin"
 python3 "$D/w1_flow_plan.py" "$C" "$EV" "$T/plan-b$b.tsv" --bank "$b"
 if [ "$b" = 0 ]; then
  H=1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac
  FM='W1_FLOW_EXPORT_PASS bank=0 visited=19699 bytes=39962 ops=224004 edges=23187 conflicts=0 unresolved=15'
  RM='W1_RETURN_REPLAY_PASS bank=0 cases=3864 targets=246 checks=1020102 steps=26148'
  NM='NATIVE_W1_RETURN_MASK_PASS cases=3172 targets=199 checks=827892 steps=21356 strict_sfr_traps=692 total=3864'
 else
  H=dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac
  FM='W1_FLOW_EXPORT_PASS bank=1 visited=3669 bytes=7518 ops=37281 edges=4219 conflicts=0 unresolved=7'
  RM='W1_RETURN_REPLAY_PASS bank=1 cases=196 targets=13 checks=51750 steps=1272'
  NM='NATIVE_W1_RETURN_MASK_PASS cases=176 targets=11 checks=45936 steps=1104 strict_sfr_traps=20 total=196'
 fi
 printf '%s  %s\n' "$H" "$C" | sha256sum -c -
 headless "flow-b$b" "$C" "$FM" ExportW1FlowPcode.java "$T/export-b$b" "$T/plan-b$b.tsv"
 P="$T/export-b$b/pcode.tsv"
 python3 "$D/w1_context_flow.py" "$C" "$P" "$T/context-b$b" --bank "$b"
 python3 "$D/w1_context_flow.py" "$C" "$P" "$T/nested-b$b" --bank "$b" --returns nested
 python3 "$D/w1_return_vectors.py" "$C" "$P" "$T/vectors-b$b.tsv" --bank "$b"
 headless "replay-b$b" "$C" "$RM" W1ReturnReplay.java "$T/vectors-b$b.tsv"
 "$T/native" "$C" "$T/vectors-b$b.tsv" >"$T/native-b$b.log"
 grep -F "$NM" "$T/native-b$b.log"
done
echo W1_FLOW_FULL_PASS
