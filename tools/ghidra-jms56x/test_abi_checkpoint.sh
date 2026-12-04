#!/bin/sh
# Owner-local original W2 and its verified raw P-code graph only.
set -eu
[ "$#" -eq 5 ] || { echo "usage: sh test_abi_checkpoint.sh GHIDRA W2_CODE PCODE_TSV PINNED_NATIVE_CORE NEW_PRIVATE_OUT" >&2; exit 2; }
G=$(cd "$1" && pwd); C=$(realpath "$2"); P=$(realpath "$3"); N=$(cd "$4" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
umask 077; mkdir "$5"; T=$(cd "$5" && pwd); mkdir "$T/projects"
printf '%s  %s\n' 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54 "$C" | sha256sum -c -
for pair in "cpu.c fc454e39a52196a853cb98d40373ffd833140146" "cpu.h 54e6e1084eeaca3e736063d982852581e75d5251" "w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8"; do
 set -- $pair; test "$(git hash-object "$N/$1")" = "$2"
done
for name in native_return_replay native_carry_contract; do
 gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" "$N/cpu.c" "$D/$name.c" -o "$T/$name"
done
export GHIDRA_HEADLESS_MAXMEM=768M
python3 "$D/install_alu_profiles.py" "$G"
python3 "$D/test_abi_contracts.py"
for suffix in first repeat; do
 python3 "$D/abi_contracts.py" "$C" "$P" "$T/contracts-$suffix"
 python3 "$D/abi_contract_vectors.py" "$C" "$P" "$T/contracts-$suffix/contracts.tsv" "$T/vectors-$suffix.tsv"
done
diff -r "$T/contracts-first" "$T/contracts-repeat"
cmp "$T/vectors-first.tsv" "$T/vectors-repeat.tsv"
printf '%s  %s\n' 7d592c36a5afc4381bdb5143fa58714f68d2478d332dbf90eb7727c3beb5b8a6 "$T/contracts-first/contracts.tsv" | sha256sum -c -
"$T/native_return_replay" "$C" "$T/vectors-first.tsv" >"$T/native-masks.log"
grep -F 'NATIVE_RETURN_MASK_PASS cases=2528 targets=41 checks=664864 steps=13264 strict_sfr_traps=0 total=2528' "$T/native-masks.log"
"$T/native_carry_contract" "$C" >"$T/native-carry.log"
grep -F 'CARRY_NATIVE_PASS cases=17344 checks=457632 steps=266848' "$T/native-carry.log"
headless(){
 name=$1; marker=$2; shift 2
 "$G/support/analyzeHeadless" "$T/projects" "$name" -import "$C" -loader BinaryLoader \
  -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default -noanalysis -max-cpu 1 \
  -scriptPath "$D" -postScript "$@" -deleteProject >"$T/$name.log" 2>&1
 grep -F "$marker" "$T/$name.log"
 grep -q 'REPORT: Import succeeded' "$T/$name.log"
}
headless masks 'LEAF_REPLAY_PASS cases=2528 targets=41 checks=672453 steps=13264' LeafReturnReplay.java "$T/vectors-first.tsv"
headless carry 'CARRY_GHIDRA_PASS cases=1024 checks=289352 steps=13888 caller_JC=5' CarryReturnProbe.java
python3 "$D/carry_abi_plan.py" "$C" "$P" "$T/plan.tsv" --shared-caller
H=$(sha256sum "$T/plan.tsv"|cut -d' ' -f1)
headless export 'CARRY_ABI_EXPORT_PASS functions=4 overrides=2 variants=8 code_unchanged=true' CarryABIExport.java "$T/plan.tsv" "$H" "$T/export"
python3 "$D/verify_carry_abi.py" "$T/export"
echo ABI_CHECKPOINT_FULL_PASS
