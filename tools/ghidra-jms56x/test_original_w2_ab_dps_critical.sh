#!/bin/sh
# Read-only owner original W2: all six explicit DPS writer instructions in
# two original EA-guarded dual-DPTR copy subroutines AB00 and AB1C.
# Native older/current CPU plus independent actual original Ghidra12.2 P-code.
# Inputs and IRQ/event admission are synthetic; no production hardware proof.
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
python3 -B "$D/original_w2_dps_ea_guard_inventory.py" "$S" --out "$T/static" >"$T/static.log"
grep -F 'W2_ORIGINAL_DPS_EA_GUARD_INVENTORY_PASS explicit_DPS=6 routines=2 incoming_call_edges=187' "$T/static.log"
python3 -B "$D/original_w2_dps_ea_guard_inventory.py" "$S" --out "$T/static-repeat" >"$T/static-repeat.log"
cmp "$T/static/summary.json" "$T/static-repeat/summary.json"
cmp "$T/static/private-source-evidence.json" "$T/static-repeat/private-source-evidence.json"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" \
 "$N/cpu.c" "$D/original_w2_ab_dps_critical_native.c" -o "$T/native"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$L" \
 "$L/cpu.c" "$D/original_w2_ab_dps_critical_native.c" -o "$T/current-emu"
"$T/native" "$CODE" "$T/native.tsv" >"$T/native.log"
grep -F 'ORIGINAL_W2_AB_DPS_CRITICAL_NATIVE_PASS cases=256 steps=9504 selected_DPS1_guarded=3360 EA_restored=256' "$T/native.log"
"$T/current-emu" "$CODE" "$T/current-emu.tsv" >"$T/current-emu.log"
grep -F 'ORIGINAL_W2_AB_DPS_CRITICAL_NATIVE_PASS cases=256 steps=9504 selected_DPS1_guarded=3360 EA_restored=256' "$T/current-emu.log"
cmp "$T/native.tsv" "$T/current-emu.tsv"
export GHIDRA_HEADLESS_MAXMEM=768M
"$G/support/analyzeHeadless" "$T/projects" original_ab_dual_dptr \
  -import "$CODE" -loader BinaryLoader \
  -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default -noanalysis \
  -max-cpu 1 -scriptPath "$D" \
  -postScript OriginalW2ABDualDPTRCriticalReplay.java "$T/ghidra.tsv" \
  -deleteProject >"$T/ghidra.log" 2>&1
grep -F 'ORIGINAL_W2_AB_DPS_CRITICAL_GHIDRA_PASS cases=256 steps=9504 selected_DPS1_guarded=3360 EA_restored=256' "$T/ghidra.log"
cmp "$T/native.tsv" "$T/ghidra.tsv"
"$T/native" "$CODE" "$T/native-repeat.tsv" >"$T/native-repeat.log"
cmp "$T/native.tsv" "$T/native-repeat.tsv"
if "$T/native" "$CODE" "$T/native-bad.tsv" --bad-oracle >"$T/native-bad.log" 2>&1;then
 echo "native invalid copied XDATA oracle falsely accepted" >&2;exit 1
fi
grep -F 'W2_AB_DPS_NATIVE_FAIL original full synthetic XDATA buffer copied' "$T/native-bad.log" >/dev/null
"$G/support/analyzeHeadless" "$T/projects" original_ab_dual_dptr_bad \
  -import "$CODE" -loader BinaryLoader \
  -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default -noanalysis \
  -max-cpu 1 -scriptPath "$D" \
  -postScript OriginalW2ABDualDPTRCriticalReplay.java "$T/ghidra-bad.tsv" \
  --bad-oracle -deleteProject >"$T/ghidra-bad.log" 2>&1
grep -F 'W2_AB_DPS_GHIDRA_FAIL full synthetic XDATA expected byte' "$T/ghidra-bad.log" >/dev/null
if grep -q 'ORIGINAL_W2_AB_DPS_CRITICAL_GHIDRA_PASS' "$T/ghidra-bad.log";then
 echo "Ghidra invalid copied XDATA oracle falsely accepted" >&2;exit 1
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
assert all(len(x.split("\t"))==21 and len(x.split("\t")[-1])==512 for x in original)
assert sum(int(x.split("\t")[6]) for x in original)==9504
assert sum(int(x.split("\t")[18]) for x in original)==3360
assert sum(int(x.split("\t")[19]) for x in original)==256
assert digest("native.tsv")==digest("current-emu.tsv")==digest("native-repeat.tsv")==digest("ghidra.tsv")
assert Counter(int(x.split("\t")[0]) for x in original)=={0:128,1:128}
assert Counter(int(x.split("\t")[2]) for x in original)=={0:128,1:128}
assert Counter(int(x.split("\t")[3]) for x in original)=={0:128,1:128}
assert all(int(x.split("\t")[14])==0 for x in original)
assert all(int(x.split("\t")[15],16) == (0x84 if x.split("\t")[2]=='1' else 0x04) for x in original)
assert all(int(x.split("\t")[7],16)==0xdf65 for x in original)
assert all(int(x.split("\t")[11],16)==0xa0 for x in original)
static=json.loads((p/"static/summary.json").read_text())
assert static["all_explicit_original_DPS_writer_count"]==6
assert static["original_direct_call_edges_AB00"]==172
assert static["original_direct_call_edges_AB1C"]==15
result={
 "scope":"original W2 AB00 and AB1C real dual-DPTR data-copy instructions, actual EA bit masking around DPS1 and post-RET ABI, independent old/new native and actual original Ghidra12.2 P-code",
 "original_code_sha256":static["original_code_sha256"],
 "original_pcode_sha256":static["original_pcode_sha256"],
 "original_cfg_sha256":static["original_raw_cfg_sha256"],
 "original_classified_DPS_writer_sites":static["all_explicit_original_DPS_writer_PCs"],
 "actual_original_DPS_writer_site_count":6,
 "original_indirect_000f_callers_inferred":False,
 "original_direct_call_edges_AB00":172,
 "original_direct_call_edges_AB1C":15,
 "native_original_cases":256,
 "Ghidra_actual_original_Pcode_cases":256,
 "original_machine_steps_per_engine":9504,
 "original_DPS1_step_boundaries_guarded_by_EA0":3360,
 "original_EA_restore_executed":256,
 "original_AB00_RAM_to_XDATA_copy_cases":128,
 "original_AB1C_MOVC_CODE_to_XDATA_copy_cases":128,
 "original_EA0_and_EA1_input_cases":[128,128],
 "original_DPS0_and_DPS1_input_cases":[128,128],
 "original_copy_counts":[1,2,4,8],
 "original_ACC_B_PSW_SP_DPTR0_DPTR1_DPS_EA_256IRAM_XDATA_equal":True,
 "old_and_latest_native_emu_full_state_equal":True,
 "old_native_repeat_exact":True,
 "original_trace_sha256":digest("native.tsv"),
 "original_post_copy_DPS_forced_0_all_cases":True,
 "original_post_copy_EA_equal_input_all_cases":True,
 "original_post_copy_CY_equals_original_EA_all_cases":True,
 "negative_controls_rejected":["native wrong XDATA copied value","Ghidra wrong XDATA copied value"],
 "original_physical_IRQ_or_source":"unproved",
 "limitations":[
  "Original AB00 and AB1C are selected synthetic entries with source/dest buffers, not normal W2 reset/scheduler/ROM or physical IRQ paths.",
  "All six P-code explicit DPS writes occur in these code windows of fixed 57189-byte W2 logical Ghidra image. ROM/indirect/hardware DPS changes, ISR timing and other device modes remain unproven.",
  "Real 8051 EA is assumed as architectural interrupt enable but physical source mapping and IE register peripheral semantics are not independently validated.",
  "AB routines forcibly set DPS0 and overwrite CY with incoming EA and both DPTRs with pointer ends; C caller ABI compatibility and true incoming DPS are unknown.",
  "No real HDD/USB/SATA/power/firmware/target code execution, no release authorization or physical controller measurement."
 ]
}
(p/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
print("W2_AB_DUAL_DPTR_EA_GUARD_ORIGINAL_DIFFERENTIAL_PASS cases=256 steps=9504 protected_DPS1_boundaries=3360 original_direct_callers=187 mutants=2")
PY
