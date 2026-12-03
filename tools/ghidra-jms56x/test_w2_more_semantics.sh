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
  'D600.c 779b03370f883e7af4364761d40fcd9cd6512e447666126efaded1423e533b31' \
  'DCCE.c 38699eefdb2f732fa3757ee968a63803452c37e9b7b0224ed61fa35cb3a8443e' \
  'DC81.c c083fa324ffe882b77c507b3f99786d812ee302a267ba39d9115704f8a3f617f' \
  'DF2D.c 414326a12e264e4803c0230cd8c1dd47d449359271accb817c4f126dcbc04ed9' \
  'DED7.c 8cb44d69ebda6c459ca5e54ac81ed94d695510c725e3aef552c2717b1f2e49e6' \
  'DE52.c b40616e2a0eaa718775e0c1a5319c028e2569859e3ea1bca5630c73ca9e990d3' \
  'DE37.c 592dccbf121aa73d4bac8e59a8f6acd6600439ef23163b0878d983cc46ce7318' \
  'DDDD.c 5e123894966a752816e2b37a955d2b3bdcfd7a7273923e7f399f8b6b98faca4a' \
  'DDD4.c 1a4f4040129d7bd878d7a684ac5e828814fdae154acfca4b748ba92bfd5c788a' \
  'DEFA.c e901ffa4245d5f5a98e9eb8d3c7259d2a713eccaba5e7a28107d06a6d428c9cf' \
  'DEE5.c 2ea2a6201f85fe9a6722d5843136a7d6a9f4fbeab94a39bc2e50c709f46c6c66' \
  'DEBB.c c319a07e51ca1cb007f0cc45c995a234e158ce9dd5932a9928a8e169682e6a96' \
  'DF48.c e633103ffea582da339f3e691b5d7d3c3a9511433ff9f91894cdbc864e0f009c'
do
  set -- $spec
  printf '%s  %s\n' "$2" "$C/$1" | sha256sum -c - >/dev/null
done
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" \
    "$N/cpu.c" "$D/native_w2_more_setters.c" -o "$T/native"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$C" \
    "$D/generated_w2_more_setters.c" -o "$T/generated"
"$T/native" "$CODE" "$T/native.tsv" >"$T/native.log"
grep -F 'CALLBACK_MORE_NATIVE_PASS entries=13 cases=1664 steps=6656 oracle=byte_exact' "$T/native.log"
"$T/generated" "$T/generated.tsv" >"$T/generated.log"
grep -F 'GENERATED_MORE_C_PASS entries=13 cases=1664 full_iram_bytes=256' "$T/generated.log"
python3 -B "$D/compare_w2_more_setters.py" "$T/native.tsv" "$T/generated.tsv" >"$T/c-compare.log"
grep -F 'GENERATED_MORE_C_COMPARE_PASS entries=13 cases=1664 full_iram_bytes=256' "$T/c-compare.log"
export GHIDRA_HEADLESS_MAXMEM=768M
"$G/support/analyzeHeadless" "$T/projects" replay -import "$CODE" \
    -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
    -noanalysis -max-cpu 1 -scriptPath "$D" -postScript W2MoreSetterReplay.java "$T/ghidra.tsv" \
    -deleteProject >"$T/ghidra.log" 2>&1
grep -F 'CALLBACK_MORE_GHIDRA_PASS entries=13 cases=1664 steps=6656' "$T/ghidra.log"
cmp "$T/native.tsv" "$T/ghidra.tsv"
printf '%s  %s\n' 6a5ac0a4a9134021101e2c63d8363bece96ec0f87b4fbd2164180b4398d9fa32 "$T/native.tsv" | sha256sum -c -
printf '%s  %s\n' 74716bcf71df0d8a61b55c907c70d64bb93ef5d32524f155cdb3af1e56989620 "$T/generated.tsv" | sha256sum -c -
# Repeat native original execution without fixture or CPU-state carryover.
"$T/native" "$CODE" "$T/native-again.tsv" >"$T/native-again.log"
cmp "$T/native.tsv" "$T/native-again.tsv"
# Three independent wrong-result controls. All must be rejected.
if "$T/native" "$CODE" "$T/native-bad.tsv" --bad-oracle >"$T/native-bad.log" 2>&1; then
  echo 'native bad-oracle falsely accepted' >&2; exit 1
fi
grep -F 'CALLBACK_MORE_NATIVE_FAIL independent IRAM oracle' "$T/native-bad.log" >/dev/null
"$T/generated" "$T/generated-bad.tsv" --bad-oracle >"$T/generated-bad.log"
if python3 -B "$D/compare_w2_more_setters.py" "$T/native.tsv" "$T/generated-bad.tsv" >"$T/generated-bad-compare.log" 2>&1; then
  echo 'generated-C bad-oracle falsely accepted' >&2; exit 1
fi
grep -F "AssertionError: (0, 'IRAM')" "$T/generated-bad-compare.log" >/dev/null
"$G/support/analyzeHeadless" "$T/projects" wrong_oracle -import "$CODE" \
    -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
    -noanalysis -max-cpu 1 -scriptPath "$D" \
    -postScript W2MoreSetterReplay.java "$T/ghidra-bad.tsv" --bad-oracle \
    -deleteProject >"$T/ghidra-bad.log" 2>&1
grep -F 'CALLBACK_MORE_GHIDRA_FAIL IRAM' "$T/ghidra-bad.log" >/dev/null
if grep -q 'CALLBACK_MORE_GHIDRA_PASS' "$T/ghidra-bad.log"; then
  echo 'Ghidra bad-oracle falsely accepted' >&2;exit 1
fi
python3 -B - "$T" <<'PY'
import hashlib,json,sys
from pathlib import Path
p=Path(sys.argv[1])
digest=lambda x: hashlib.sha256((p/x).read_bytes()).hexdigest()
raw=(p/'native.tsv').read_text().splitlines()
assert len(raw)==1664
entries=sorted({int(x.split('\t')[0],16) for x in raw})
assert entries==[0xd600,0xdc81,0xdcce,0xddd4,0xdddd,0xde37,0xde52,0xdebb,0xded7,0xdee5,0xdefa,0xdf2d,0xdf48]
assert sum(int(x.split('\t')[5]) for x in raw)==6656
result={
 "scope":"original machine-level native and Ghidra 8051 exact replay; selected Ghidra C IRAM mapping only",
 "entries":13,"cases":1664,"machine_steps":6656,"full_iram_bytes_per_case":256,
 "original_native_ghidra_byte_exact":True,
 "selected_generated_c_iram_byte_exact":True,
 "native_repeat_byte_exact":True,
 "negative_controls_rejected":["native_wrong_iram_oracle","generated_c_wrong_iram_oracle","ghidra_wrong_iram_oracle"],
 "native_ghidra_trace_sha256":digest("native.tsv"),
 "generated_c_trace_sha256":digest("generated.tsv"),
 "original_code_sha256":"2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54",
 "original_emulator_core_commit":"32d3483d59658f67408b1e9a729ee06882918d6b",
 "qualified_contract":"Thirteen additional short status/callback pointer and flag mutators, original native/Ghidra exact CPU and full IRAM; emitted C exactly reproduces all IRAM bytes only",
 "limitations":[
    "The generated C source is decompiler pseudocode with manually bound IRAM globals; not firmware-target compiled or linked",
    "No proof of runtime callback entry, physical IRQ, transport, timing or backend effects",
    "Only thirteen additional selected small C bodies, explicit finite fixtures; no claim other firmware C is equivalent"
 ]
}
(p/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
print("CALLBACK_MORE_FULL_QUALIFICATION_PASS entries=13 cases=1664 original_Ghidra_native_C=match 3_mutants_rejected")
PY
