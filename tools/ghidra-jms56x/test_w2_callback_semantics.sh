#!/bin/sh
# Offline owner-private exact original machine-code/P-code/Ghidra-C differential.
# No physical device commands or generated C committed. Refuse non-pinned inputs.
set -eu
[ "$#" -eq 5 ] || { echo "usage: $0 GHIDRA_ROOT W2_CODE NATIVE_CORE PRIVATE_GHIDRA_C_DIR NEW_PRIVATE_OUTPUT" >&2; exit 2; }
G=$(cd "$1" && pwd)
CODE=$(realpath "$2")
N=$(cd "$3" && pwd)
C=$(cd "$4" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
umask 077
mkdir "$5"
T=$(cd "$5" && pwd)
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
# Exact selected emitted Ghidra pseudocode, private and opt-in only.
for spec in \
  'DEEC.c a6ec06cc2ceb3dfaff8abc495209e6b3bf2780238dd7abc47a6e2419a1695927' \
  'DEF3.c fb0971d543a5d19b71a7e946e65fd9741af54f210546562b54d59aa1f0ffc3a3' \
  'DD7C.c b9219986d94c684e78ec4ed5701939982cf7e53ad1f523ab6d7fb55c44d68a17' \
  'DDA4.c 28b4e371c042b1496b495723a1e61d626768de2a2a38e83e9bb40ebdb84d24d2' \
  'DE40.c 9c413b5f4999422db19b33673639f01e8a2b23c3089e2684ba3b0b5b970e28c4' \
  'DE49.c 6fe08b090117ad3eb679489b3634263847e96f7d813c7980c24185a10b095615' \
  'D6B9.c a1dabc2cb40b19ac33e06712a3552d7370589b410a37959f6f51b2b0560cf868'
do
  set -- $spec
  printf '%s  %s\n' "$2" "$C/$1" | sha256sum -c - >/dev/null
done
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" \
    "$N/cpu.c" "$D/native_w2_callback_setters.c" -o "$T/native"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$C" \
    "$D/generated_w2_callback_setters.c" -o "$T/generated"
"$T/native" "$CODE" "$T/native.tsv" >"$T/native.log"
grep -F 'CALLBACK_SETTER_NATIVE_PASS entries=7 cases=896 steps=3136 oracle=byte_exact' "$T/native.log"
"$T/generated" "$T/generated.tsv" >"$T/generated.log"
grep -F 'GENERATED_C_CALLBACK_PASS entries=7 cases=896 full_iram_bytes=256' "$T/generated.log"
python3 -B "$D/compare_w2_callback_setters.py" "$T/native.tsv" "$T/generated.tsv" >"$T/c-compare.log"
grep -F 'GENERATED_C_CALLBACK_COMPARE_PASS entries=7 cases=896 full_iram_bytes=256' "$T/c-compare.log"
export GHIDRA_HEADLESS_MAXMEM=768M
"$G/support/analyzeHeadless" "$T/projects" replay -import "$CODE" \
    -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
    -noanalysis -max-cpu 1 -scriptPath "$D" -postScript W2CallbackSetterReplay.java "$T/ghidra.tsv" \
    -deleteProject >"$T/ghidra.log" 2>&1
grep -F 'CALLBACK_SETTER_GHIDRA_PASS entries=7 cases=896 steps=3136' "$T/ghidra.log"
cmp "$T/native.tsv" "$T/ghidra.tsv"
# Repeat native original execution without fixture or CPU-state carryover.
"$T/native" "$CODE" "$T/native-again.tsv" >"$T/native-again.log"
cmp "$T/native.tsv" "$T/native-again.tsv"
# Three independent wrong-result controls. All must be rejected.
if "$T/native" "$CODE" "$T/native-bad.tsv" --bad-oracle >"$T/native-bad.log" 2>&1; then
  echo 'native bad-oracle falsely accepted' >&2; exit 1
fi
grep -F 'CALLBACK_SETTER_NATIVE_FAIL independent IRAM oracle' "$T/native-bad.log" >/dev/null
"$T/generated" "$T/generated-bad.tsv" --bad-oracle >"$T/generated-bad.log"
if python3 -B "$D/compare_w2_callback_setters.py" "$T/native.tsv" "$T/generated-bad.tsv" >"$T/generated-bad-compare.log" 2>&1; then
  echo 'generated-C bad-oracle falsely accepted' >&2; exit 1
fi
grep -F "AssertionError: (0, 'IRAM')" "$T/generated-bad-compare.log" >/dev/null
"$G/support/analyzeHeadless" "$T/projects" wrong_oracle -import "$CODE" \
    -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
    -noanalysis -max-cpu 1 -scriptPath "$D" \
    -postScript W2CallbackSetterReplay.java "$T/ghidra-bad.tsv" --bad-oracle \
    -deleteProject >"$T/ghidra-bad.log" 2>&1
grep -F 'CALLBACK_SETTER_GHIDRA_FAIL IRAM' "$T/ghidra-bad.log" >/dev/null
if grep -q 'CALLBACK_SETTER_GHIDRA_PASS' "$T/ghidra-bad.log"; then
  echo 'Ghidra bad-oracle falsely accepted' >&2;exit 1
fi
python3 -B - "$T" <<'PY'
import hashlib,json,sys
from pathlib import Path
p=Path(sys.argv[1])
digest=lambda x: hashlib.sha256((p/x).read_bytes()).hexdigest()
raw=(p/'native.tsv').read_text().splitlines()
assert len(raw)==896
entries=sorted({int(x.split('\t')[0],16) for x in raw})
assert entries==[0xd6b9,0xdd7c,0xdda4,0xde40,0xde49,0xdeec,0xdef3]
assert sum(int(x.split('\t')[5]) for x in raw)==3136
result={
 "scope":"original machine-level native and Ghidra 8051 exact replay; selected Ghidra C IRAM mapping only",
 "entries":7,"cases":896,"machine_steps":3136,"full_iram_bytes_per_case":256,
 "original_native_ghidra_byte_exact":True,
 "selected_generated_c_iram_byte_exact":True,
 "native_repeat_byte_exact":True,
 "negative_controls_rejected":["native_wrong_iram_oracle","generated_c_wrong_iram_oracle","ghidra_wrong_iram_oracle"],
 "native_ghidra_trace_sha256":digest("native.tsv"),
 "generated_c_trace_sha256":digest("generated.tsv"),
 "original_code_sha256":"2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54",
 "original_emulator_core_commit":"32d3483d59658f67408b1e9a729ee06882918d6b",
 "qualified_contract":"Seven short callback pointer/bit setter candidates, exact full IRAM, CPU ACC/B/PSW/SP and two DPTR/DPS; C scope only IRAM writes",
 "limitations":[
    "The generated C source is decompiler pseudocode with manually bound IRAM globals; not firmware-target compiled or linked",
    "No proof of runtime callback entry, physical IRQ, transport, timing or backend effects",
    "Only seven selected short C bodies, explicit finite fixtures; no claim other candidate C is equivalent"
 ]
}
(p/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
print("CALLBACK_SETTER_FULL_QUALIFICATION_PASS entries=7 cases=896 original_Ghidra_native_C=match 3_mutants_rejected")
PY
