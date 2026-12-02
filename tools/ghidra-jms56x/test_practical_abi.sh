#!/bin/sh
# Owner-local exact W2 CODE and raw graph. No original-derived output in Git.
set -eu
[ "$#" -eq 5 ] || { echo "usage: sh test_practical_abi.sh GHIDRA W2_CODE PCODE_TSV PINNED_NATIVE_CORE NEW_PRIVATE_OUT" >&2; exit 2; }
G=$(cd "$1" && pwd); C=$(realpath "$2"); P=$(realpath "$3"); N=$(cd "$4" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
umask 077; mkdir "$5"; T=$(cd "$5" && pwd); mkdir "$T/projects"
printf '%s  %s\n' 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54 "$C" | sha256sum -c -
for pair in "cpu.c c3dacdd0f22d0409a5d7cff911cb6175e08765da" "cpu.h 961d4c44e363ec5762e5cdcbdf2c8f6d9d720b18" "w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8"; do
 set -- $pair; test "$(git hash-object "$N/$1")" = "$2"
done
export GHIDRA_HEADLESS_MAXMEM=768M
python3 "$D/install_alu_profiles.py" "$G"
python3 "$D/install_b0_analysis.py" "$G"
python3 "$D/practical_abi.py" "$C" "$P" "$T/plan"
python3 "$D/practical_abi.py" "$C" "$P" "$T/plan-repeat"
diff -r "$T/plan" "$T/plan-repeat"
headless(){
 name=$1; profile=$2; marker=$3; shift 3
 "$G/support/analyzeHeadless" "$T/projects" "$name" -import "$C" -loader BinaryLoader \
  -processor "$profile" -cspec default -noanalysis -max-cpu 1 -scriptPath "$D" \
  -postScript "$@" -deleteProject >"$T/$name.log" 2>&1
 grep -F "$marker" "$T/$name.log"
 grep -q 'REPORT: Import succeeded' "$T/$name.log"
}
for b in dynamic b0; do
 plan="$T/plan/abi-$b.tsv"; H=$(sha256sum "$plan"|cut -d' ' -f1)
 case "$b" in
 dynamic) profile=8051:BE:16:JMS56x-W2-alu-experimental; entries=2;;
 b0) profile=8051:BE:16:JMS56x-W2-b0-analysis; entries=5;;
 esac
 headless "$b" "$profile" "PRACTICAL_ABI_EXPORT_PASS profile=$b entries=$entries code_unchanged=true" PracticalABIExport.java "$plan" "$H" "$T/$b"
done
python3 "$D/verify_practical_abi.py" "$C" "$T/plan" "$T/dynamic" "$T/b0"
# Negative control: caller supplies matching SHA for a modified plan. It must
# still fail the independently pinned qualification gate before creating output.
sed 's/jm_zero4_a/jm_bad_override/' "$T/plan/abi-dynamic.tsv" >"$T/bad.tsv"
H=$(sha256sum "$T/bad.tsv"|cut -d' ' -f1)
"$G/support/analyzeHeadless" "$T/projects" bad -import "$C" -loader BinaryLoader \
 -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default -noanalysis -max-cpu 1 -scriptPath "$D" \
 -postScript PracticalABIExport.java "$T/bad.tsv" "$H" "$T/bad-output" -deleteProject >"$T/bad.log" 2>&1
grep -F 'unqualified ABI plan; review required' "$T/bad.log"
test ! -e "$T/bad-output"
! grep -q PRACTICAL_ABI_EXPORT_PASS "$T/bad.log"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" "$N/cpu.c" "$D/native_event_caller.c" -o "$T/event-native"
"$T/event-native" "$C" "$T/event-native.tsv" >"$T/event-native.log"
grep -F 'EVENT_CALLER_NATIVE_PASS cases=512 steps=6464 ordered_reads=960 writes=512' "$T/event-native.log"
headless event 8051:BE:16:JMS56x-W2-alu-experimental 'EVENT_CALLER_GHIDRA_PASS cases=512 steps=6464 checks=141125' EventCallerReplay.java "$T/event-ghidra.tsv"
cmp "$T/event-native.tsv" "$T/event-ghidra.tsv"
printf '%s  %s\n' 5fe1451cd69adab7c257a287f9dc113e81f559827e1062b297a13b859f209415 "$T/event-native.tsv"|sha256sum -c -
echo PRACTICAL_ABI_FULL_PASS
