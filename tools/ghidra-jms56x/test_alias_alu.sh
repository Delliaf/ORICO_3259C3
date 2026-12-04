#!/bin/sh
# Native differential and synthetic alias suite; original input only if supplied.
# No uploads, no hardware access. JAVA_HOME/PATH must select the pinned JDK.
set -eu
[ "$#" -eq 3 ] || [ "$#" -eq 5 ] || {
 echo "usage: sh test_alias_alu.sh GHIDRA PINNED_NATIVE_CORE NEW_OUT [OWNER_SPI PINNED_E0_ROOT]" >&2;exit 2; }
G=$(cd "$1" && pwd); N=$(cd "$2" && pwd); D=$(cd "$(dirname "$0")" && pwd)
if [ "$#" -eq 5 ]; then SPI=$(realpath "$4"); E=$(cd "$5" && pwd);fi
umask 077; mkdir "$3"; T=$(cd "$3" && pwd);mkdir "$T/projects"
for pair in "cpu.c a25aa914142c4da71fb78d648089355cdfa74a55" "cpu.h 87929a58e9bbd87c2827284aa2f7998097512e91" "w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8"; do
 set -- $pair
 test "$(git hash-object "$N/$1")" = "$2"
done
python3 "$D/install_alias_profiles.py" "$G"
python3 "$D/install_alu_profiles.py" "$G"
python3 "$D/alias_fixture.py" "$T/alias.bin"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" "$N/cpu.c" "$D/alu_native_reference.c" -o "$T/alu-ref"
"$T/alu-ref" "$T/alu.bin" "$T/reference.bin"
export GHIDRA_HEADLESS_MAXMEM=768M
run(){
 name=$1; lang=$2; input=$3; marker=$4; shift 4
 "$G/support/analyzeHeadless" "$T/projects" "$name" -import "$input" -loader BinaryLoader \
  -processor "$lang" -cspec default -noanalysis -max-cpu 1 -scriptPath "$D" -postScript "$@" -deleteProject >"$T/$name.log" 2>&1
 grep -F "$marker" "$T/$name.log"
 grep -q 'REPORT: Import succeeded' "$T/$name.log"
}
for w in 1 2; do
 for v in alias alu; do
  run "$v-alias-w$w" "8051:BE:16:JMS56x-W$w-$v-experimental" "$T/alias.bin" 'BANK_BIT_ALIAS_PASS checks=733177 steps=244048' BankBitAliasTest.java
 done
 run "native-w$w" "8051:BE:16:JMS56x-W$w-alu-experimental" "$T/alu.bin" 'NATIVE_ALU_COMPARE_PASS cases=590592 total=590592 stride=1' NativeALUCompare.java "$T/reference.bin" 1
done
if [ "${SPI:-}" ]; then
 for b in 0 1; do
  R="$T/b${b}w2"
  python3 "$D/code_context.py" "$SPI" --emulator-root "$E" --ghidra "$G" --out "$R" --bank "$b" --window 2 --profile jms56x-w2-alu --prepare-only
  run "irq-b$b" 8051:BE:16:JMS56x-W2-alu-experimental "$R/segment-0.bin" 'ORIGINAL_IRQ_ALIAS_PASS cases=64 checks=3349 steps=480 parity_mismatches=0' OriginalIRQAliasProbe.java
 done
fi
echo ALIAS_ALU_REGRESSION_PASS
