#!/bin/sh
# Owner-private original machine-code/P-code computed-table differential.
# Structural-only proof of indexed W2 JMP dispatch table, never C/ABI proof.
set -eu
[ "$#" -eq 4 ] || { echo "usage: $0 GHIDRA_ROOT ORIGINAL_W2_CODE PINNED_EMULATOR_CORE NEW_PRIVATE_OUTPUT" >&2; exit 2; }
G=$(cd "$1" && pwd)
CODE=$(realpath "$2")
N=$(cd "$3" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
umask 077
mkdir "$4"
T=$(cd "$4" && pwd)
mkdir "$T/projects"
printf '%s  %s\n' '2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54' "$CODE" | sha256sum -c -
for spec in \
  'cpu.c 9d415598e8aec1af21f6a8b890dcf1ed4c6e3820' \
  'cpu.h b6ef4ddde296a36a0ecaf445ec343754b61c198b' \
  'w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8'
do
  set -- $spec
  test "$(git hash-object "$N/$1")" = "$2"
done
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" \
    "$N/cpu.c" "$D/original_w2_arithmetic_native.c" -o "$T/native"
"$T/native" "$CODE" "$T/native.tsv" >"$T/native.log"
grep -F 'ARITH_TABLE_NATIVE_PASS tables=9 stubs=95 cases=760 steps=5952' "$T/native.log"
export GHIDRA_HEADLESS_MAXMEM=768M
"$G/support/analyzeHeadless" "$T/projects" arithmetic -import "$CODE" \
    -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
    -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2ArithmeticTableReplay.java "$T/ghidra.tsv" \
    -deleteProject >"$T/ghidra.log" 2>&1
grep -F 'ARITH_TABLE_GHIDRA_PASS tables=9 stubs=95 cases=760 steps=5952' "$T/ghidra.log"
cmp "$T/native.tsv" "$T/ghidra.tsv"
"$T/native" "$CODE" "$T/native-again.tsv" >"$T/native-again.log"
cmp "$T/native.tsv" "$T/native-again.tsv"
# Both independent original engines must reject an intentionally inverted
# first-table entry expected destination, without claiming physical behavior.
if "$T/native" "$CODE" "$T/native-bad.tsv" --bad-oracle >"$T/native-bad.log" 2>&1; then
    echo "native invalid expected target accepted" >&2; exit 1
fi
grep -F 'ARITH_TABLE_NATIVE_FAIL computed jump lands at exact original classified LJMP target' "$T/native-bad.log" >/dev/null
"$G/support/analyzeHeadless" "$T/projects" arithmetic_wrong -import "$CODE" \
    -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
    -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2ArithmeticTableReplay.java \
    "$T/ghidra-bad.tsv" --bad-oracle -deleteProject >"$T/ghidra-bad.log" 2>&1
grep -F 'ARITH_TABLE_GHIDRA_FAIL computed jump exact original LJMP' "$T/ghidra-bad.log" >/dev/null
if grep -q 'ARITH_TABLE_GHIDRA_PASS' "$T/ghidra-bad.log"; then
    echo "Ghidra invalid expected target accepted" >&2; exit 1
fi
python3 -B - "$T" <<'PY'
import hashlib,json,sys
from pathlib import Path
p=Path(sys.argv[1])
digest=lambda x: hashlib.sha256((p/x).read_bytes()).hexdigest()
raw=(p/'native.tsv').read_text().splitlines()
assert len(raw)==760
entries={x.split('\t')[1] for x in raw}
assert len(entries)==95
assert len({x.split('\t')[0] for x in raw})==9
assert sum(int(x.split('\t')[5]) for x in raw)==5952
assert all(len(x.split('\t'))==15 and len(x.split('\t')[-1])==512 for x in raw)
assert digest('native.tsv')==digest('ghidra.tsv')==digest('native-again.tsv')
result={
 "scope":"original W2 selected table dispatch code-only synthetic DPS0 bounded indices",
 "tables":9,"distinct_ljmp_stubs":95,"cases":760,"original_machine_steps_per_engine":5952,
 "native_and_ghidra_original_architecture_byte_exact":True,
 "full_IRAM_bytes_per_case":256,
 "registers_compared":["ACC","B","PSW","SP","DPTR0","DPTR1","DPS"],
 "original_native_repeated_exact":True,
 "wrong_target_controls_rejected":["native","Ghidra"],
 "original_trace_sha256":digest("native.tsv"),
 "original_code_sha256":"2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54",
 "original_emulator_core_commit":"32d3483d59658f67408b1e9a729ee06882918d6b",
 "limitations":[
  "Synthetic in-table selector indices; no source-guard reachability, physical callback, IRQ, bus or timing proof",
  "Original machine and P-code; no compiled decompiler C semantic equivalence",
  "Only DPS0; no proof DPS1 is valid for this table-setup sequence",
  "Stop immediately at target of original LJMP stub; target body not executed or semantically proved"
 ]
}
(p/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
print("W2_ARITHMETIC_DIFFERENTIAL_PASS tables=9 stubs=95 cases=760 negative_controls=2")
PY
