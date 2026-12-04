#!/bin/sh
# Original W2 D713 and D724 separate IE/EA source-bit gates to SFR E8.
# 128 native strict atomic E8 refusals; 128 original RET; Ghidra original
# P-code source-state matches BEFORE E8 and uses explicit generic shadow
# copies only AFTER the comparison as an intentionally unqualified model.
set -eu
[ "$#" -eq 5 ] || {
 echo "usage: $0 GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_OLDER_EMU_CORE PINNED_CURRENT_EMU_CORE NEW_PRIVATE_OUTPUT" >&2
 exit 2
}
G=$(cd "$1" && pwd)
S=$(cd "$2" && pwd)
N=$(cd "$3" && pwd)
L=$(cd "$4" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
umask 077
mkdir "$5"
T=$(cd "$5" && pwd)
mkdir "$T/projects"
CODE="$S/owner-decompile.S2gDec/original-plan/w2/code.bin"
printf '%s  %s\n' 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54 "$CODE" | sha256sum -c -
for spec in \
  'cpu.c 9d415598e8aec1af21f6a8b890dcf1ed4c6e3820' \
  'cpu.h b6ef4ddde296a36a0ecaf445ec343754b61c198b' \
  'w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8'
do
 set -- $spec
 test "$(git hash-object "$N/$1")" = "$2"
done
for spec in \
  'cpu.c 8bd89b80d7070b0d1ba7bcf152de7ce7e80ff596' \
  'cpu.h b6ef4ddde296a36a0ecaf445ec343754b61c198b' \
  'w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8'
do
 set -- $spec
 test "$(git hash-object "$L/$1")" = "$2"
done
python3 -B "$D/original_w2_e8_ie_static_inventory.py" "$S" --out "$T/static" >"$T/static.log"
grep -F 'W2_E8_IE_ORIGINAL_STATIC_PASS E8_writer_sites=6 direct_D713=19 direct_D724=2' "$T/static.log"
python3 -B "$D/original_w2_e8_ie_static_inventory.py" "$S" --out "$T/static-repeat" >"$T/static-repeat.log"
cmp "$T/static/summary.json" "$T/static-repeat/summary.json"
cmp "$T/static/private-e8-inventory.json" "$T/static-repeat/private-e8-inventory.json"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" \
 "$N/cpu.c" "$D/original_w2_d713_d724_e8_native.c" -o "$T/native"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$L" \
 "$L/cpu.c" "$D/original_w2_d713_d724_e8_native.c" -o "$T/current-emu"
"$T/native" "$CODE" "$T/native.tsv" >"$T/native.log"
grep -F 'ORIGINAL_W2_D713_D724_E8_NATIVE_PASS cases=256 steps_before_frontier=896 atomic_SFR_E8_refusals=128 original_RET=128' "$T/native.log"
"$T/current-emu" "$CODE" "$T/current-emu.tsv" >"$T/current-emu.log"
grep -F 'ORIGINAL_W2_D713_D724_E8_NATIVE_PASS cases=256 steps_before_frontier=896 atomic_SFR_E8_refusals=128 original_RET=128' "$T/current-emu.log"
cmp "$T/native.tsv" "$T/current-emu.tsv"
export GHIDRA_HEADLESS_MAXMEM=768M
"$G/support/analyzeHeadless" "$T/projects" original_d713_d724_e8 \
  -import "$CODE" -loader BinaryLoader \
  -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default -noanalysis \
  -max-cpu 1 -scriptPath "$D" \
  -postScript OriginalW2D713D724E8FrontierReplay.java "$T/ghidra.tsv" \
  -deleteProject >"$T/ghidra.log" 2>&1
grep -F 'ORIGINAL_W2_D713_D724_E8_GHIDRA_FRONTIER_PASS cases=256 steps_before_frontier=896 hypothetical_shadow_E8_writes=128 native_only_refusal_frontiers=128 original_RET=128' "$T/ghidra.log"
cmp "$T/native.tsv" "$T/ghidra.tsv"
"$T/native" "$CODE" "$T/native-repeat.tsv" >"$T/native-repeat.log"
cmp "$T/native.tsv" "$T/native-repeat.tsv"
if "$T/native" "$CODE" "$T/native-bad.tsv" --bad-oracle >"$T/native-bad.log" 2>&1;then
 echo "native invalid IE0/EA expected oracle falsely accepted" >&2;exit 1
fi
grep -F 'ORIGINAL_E8_IE_ORACLE_MISMATCH root=0' "$T/native-bad.log" >/dev/null
"$G/support/analyzeHeadless" "$T/projects" original_d713_d724_e8_bad \
  -import "$CODE" -loader BinaryLoader \
  -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default -noanalysis \
  -max-cpu 1 -scriptPath "$D" \
  -postScript OriginalW2D713D724E8FrontierReplay.java "$T/ghidra-bad.tsv" \
  --bad-oracle -deleteProject >"$T/ghidra-bad.log" 2>&1
grep -F 'W2_D713_D724_E8_GHIDRA_FAIL IE0/EA original source bit semantics' "$T/ghidra-bad.log" >/dev/null
if grep -q 'ORIGINAL_W2_D713_D724_E8_GHIDRA_FRONTIER_PASS' "$T/ghidra-bad.log";then
 echo "Ghidra invalid IE0/EA expected oracle falsely accepted" >&2;exit 1
fi
python3 -B - "$T" <<'PY'
import hashlib,json,sys
from pathlib import Path
from collections import Counter
p=Path(sys.argv[1])
digest=lambda name: hashlib.sha256((p/name).read_bytes()).hexdigest()
original=(p/"native.tsv").read_text().splitlines()
assert len(original)==256
assert len({tuple(x.split("\t")[:6]) for x in original})==256
assert all(len(x.split("\t"))==19 and len(x.split("\t")[-1])==512 for x in original)
assert sum(int(x.split("\t")[6]) for x in original)==896
assert digest("native.tsv")==digest("current-emu.tsv")==digest("native-repeat.tsv")==digest("ghidra.tsv")
assert Counter(int(x.split("\t")[0]) for x in original)=={0:128,1:128}
assert Counter(int(x.split("\t")[2]) for x in original)=={0:128,1:128}
assert sum(int(x.split("\t")[17]) for x in original)==128
assert all(x.split("\t")[7]==('D71E' if x.split("\t")[0]=='0' else 'D72F') for x in original if x.split("\t")[2]=='1')
assert all(x.split("\t")[7]=='DF65' for x in original if x.split("\t")[2]=='0')
assert all(x.split("\t")[16] == ('37' if x.split("\t")[4]=='0' else '36') for x in original)
static=json.loads((p/"static/summary.json").read_text())
assert static["original_classified_SFR_E8_writer_count"]==6
assert static["original_D713_direct_callsite_count"]==19
assert static["original_D724_direct_callsite_count"]==2
result={
 "scope":"original W2 D713/D724 IE0/EA source-bit gates and distinct strict native SFR E8 source trap frontiers, compared to Ghidra12.2 original-P-code pre-E8 state and a deliberately permissive model-only SFR shadow continuation",
 "original_code_sha256":static["original_code_sha256"],
 "original_pcode_sha256":static["original_pcode_sha256"],
 "original_cfg_sha256":static["original_cfg_sha256"],
 "all_explicit_original_SFR_E8_writer_sites":static["original_classified_SFR_E8_writer_pcs"],
 "all_explicit_original_SFR_E8_writer_count":6,
 "original_D713_direct_callers":19,
 "original_D724_direct_callers":2,
 "native_original_cases":256,
 "Ghidra_original_frontier_cases":256,
 "native_original_retired_machine_steps_before_frontiers":896,
 "Ghidra_original_retired_machine_steps_before_frontiers":896,
 "original_gate_disabled_RET_cases":128,
 "original_gate_enabled_native_atomic_SFR_E8_refusals":128,
 "Ghidra_post_comparison_GENERIC_shadow_E8_copies":128,
 "original_gate_enabled_Ghidra_hardware_E8_semantics_qualified":False,
 "old_and_latest_native_emu_full_state_equal":True,
 "native_atomic_no_change_at_E8_refusal":True,
 "old_native_repeat_exact":True,
 "three_engines_full_state_equal_before_SFR_E8":True,
 "original_trace_sha256":digest("native.tsv"),
 "all_256_IRAM_bytes_compared":True,
 "registers_compared":["ACC","B","PSW","SP","DPTR0","DPTR1","DPS","IE","E8"],
 "negative_controls_rejected":["native wrong expected IE source bit","Ghidra wrong expected IE source bit"],
 "actual_physical_SFR_E8_peripheral_semantics":"unproved",
 "real_original_IRQ_status_source":"unproved",
 "limitations":[
  "Synthetic D713/D724 function entries with gated software flags and IE bit latch, not real original reset/ISR/ROM or physical IRQ admission.",
  "Actual Ghidra P-code treats SFR E8 as an ordinary byte COPY, but this is explicitly unqualified silicon behavior; no physical E8 effect may be inferred after frontier.",
  "Native strict SFR E8 failure is an emulator refusal, not evidence that genuine hardware crashes; source gate bit stays set because test stops before CLR bit08/0B.",
  "Classified W2 logical Ghidra 57189-byte CODE image only, larger EMU archive and ROM not proven, no compiled target C ABI or flashed firmware.",
  "No user controller, USB/SATA/disk/power/data integrity or safe firmware release qualified."
 ]
}
(p/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
print("W2_D713_D724_E8_ORIGINAL_FRONTIER_DIFFERENTIAL_PASS cases=256 steps=896 native_strict_refusals=128 Ghidra_generic_copies=128 mutants=2")
PY
