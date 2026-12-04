#!/bin/sh
# Owner-private original W2: pinned Ghidra P-code/CFG classification of MOV
# DPH/DPL,Rn and actual original machine-code paths AAEC, AAF6, 59F7.
# Older/current native original CPU + actual original Ghidra12.2 P-code,
# 4 negative controls, repeated native and source; no physical operation.
set -eu
[ "$#" -eq 5 ] || {
 echo "usage: $0 GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_OLDER_EMU_CORE PINNED_CURRENT_EMU_CORE FRESH_PRIVATE_OUTPUT" >&2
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
python3 -B "$D/original_w2_register_dptr_inventory.py" "$S" --out "$T/static" >"$T/static.log"
grep -F 'W2_ORIGINAL_Rn_TO_DPTR_STATIC_PASS direct_sites=150 AAEC_calls=66 AAF6_calls=4 R1R2_59F7_calls=10' "$T/static.log"
python3 -B "$D/original_w2_register_dptr_inventory.py" "$S" --out "$T/static-repeat" >"$T/static-repeat.log"
cmp "$T/static/summary.json" "$T/static-repeat/summary.json"
cmp "$T/static/private-Rn-DPTR-source.json" "$T/static-repeat/private-Rn-DPTR-source.json"
for root in aaec_aaf6 reg59f7;do
 if [ "$root" = aaec_aaf6 ];then
  unit=original_w2_aaec_aaf6_reg_dptr_native.c
  java=OriginalW2AAECAAF6RegisterDPTRReplay.java
  good='ORIGINAL_W2_REG_DPTR_AAEC_AAF6'
 else
  unit=original_w2_59f7_r1r2_native.c
  java=OriginalW2R1R2ReadModes59F7Replay.java
  good='ORIGINAL_W2_R1R2_59F7'
 fi
 gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" \
    "$N/cpu.c" "$D/$unit" -o "$T/$root-native"
 gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$L" \
    "$L/cpu.c" "$D/$unit" -o "$T/$root-current"
 "$T/$root-native" "$CODE" "$T/$root-native.tsv" >"$T/$root-native.log"
 "$T/$root-current" "$CODE" "$T/$root-current.tsv" >"$T/$root-current.log"
 if [ "$root" = aaec_aaf6 ];then
  grep -F "$good"_NATIVE_PASS' cases=256 steps=3904 selected_DPTR0_writes=480 selected_DPTR1_writes=480' "$T/$root-native.log"
  grep -F "$good"_NATIVE_PASS' cases=256 steps=3904 selected_DPTR0_writes=480 selected_DPTR1_writes=480' "$T/$root-current.log"
 else
  grep -F "$good"_NATIVE_PASS' cases=128 steps=640 XDATA_reads=32 CODE_reads=32 IRAM_reads=32 5A07_frontiers=32' "$T/$root-native.log"
  grep -F "$good"_NATIVE_PASS' cases=128 steps=640 XDATA_reads=32 CODE_reads=32 IRAM_reads=32 5A07_frontiers=32' "$T/$root-current.log"
 fi
 cmp "$T/$root-native.tsv" "$T/$root-current.tsv"
 export GHIDRA_HEADLESS_MAXMEM=768M
 "$G/support/analyzeHeadless" "$T/projects" "$root" \
    -import "$CODE" -loader BinaryLoader \
    -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default -noanalysis \
    -max-cpu 1 -scriptPath "$D" -postScript "$java" "$T/$root-ghidra.tsv" \
    -deleteProject >"$T/$root-ghidra.log" 2>&1
 if [ "$root" = aaec_aaf6 ];then
  grep -F "$good"_GHIDRA_PASS' cases=256 steps=3904 selected_DPTR0_writes=480 selected_DPTR1_writes=480' "$T/$root-ghidra.log"
 else
  grep -F "$good"_GHIDRA_PASS' cases=128 steps=640 XDATA_reads=32 CODE_reads=32 IRAM_reads=32 5A07_frontiers=32' "$T/$root-ghidra.log"
 fi
 cmp "$T/$root-native.tsv" "$T/$root-ghidra.tsv"
 "$T/$root-native" "$CODE" "$T/$root-native-repeat.tsv" >"$T/$root-native-repeat.log"
 cmp "$T/$root-native.tsv" "$T/$root-native-repeat.tsv"
 if "$T/$root-native" "$CODE" "$T/$root-native-bad.tsv" --bad-oracle >"$T/$root-native-bad.log" 2>&1;then
  echo "invalid original native memory/ACC oracle falsely accepted: $root" >&2;exit 1
 fi
 if [ "$root" = aaec_aaf6 ];then
   grep -F 'W2_REGDPTR_NATIVE_FAIL full exact synthetic XDATA buffer' "$T/$root-native-bad.log" >/dev/null
 else
   grep -F 'ORIGINAL_R1R2_ACC_ORACLE_MISMATCH mi=1' "$T/$root-native-bad.log" >/dev/null
 fi
 "$G/support/analyzeHeadless" "$T/projects" "$root"-bad \
    -import "$CODE" -loader BinaryLoader \
    -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default -noanalysis \
    -max-cpu 1 -scriptPath "$D" -postScript "$java" "$T/$root-ghidra-bad.tsv" \
    --bad-oracle -deleteProject >"$T/$root-ghidra-bad.log" 2>&1
 if [ "$root" = aaec_aaf6 ];then
   grep -F 'W2_REGDPTR_GHIDRA_FAIL full synthetic XDATA buffer copied' "$T/$root-ghidra-bad.log" >/dev/null
 else
   grep -F 'W2_R1R2_GHIDRA_FAIL ACC expected oracle' "$T/$root-ghidra-bad.log" >/dev/null
 fi
 if grep -Fq "$good"_GHIDRA_PASS "$T/$root-ghidra-bad.log";then
  echo "invalid original Ghidra memory/ACC oracle falsely accepted: $root" >&2;exit 1
 fi
done
python3 -B - "$T" <<'PY'
import hashlib,json,sys
from pathlib import Path
from collections import Counter
p=Path(sys.argv[1])
digest=lambda name:hashlib.sha256((p/name).read_bytes()).hexdigest()
aa=(p/"aaec_aaf6-native.tsv").read_text().splitlines()
r1=(p/"reg59f7-native.tsv").read_text().splitlines()
assert len(aa)==256 and len(r1)==128
assert len({tuple(x.split('\t')[:6]) for x in aa})==256
assert len({tuple(x.split('\t')[:5]) for x in r1})==128
assert all(len(x.split('\t'))==20 and len(x.split('\t')[-1])==512 for x in aa)
assert all(len(x.split('\t'))==20 and len(x.split('\t')[-1])==512 for x in r1)
assert sum(int(x.split('\t')[6]) for x in aa)==3904
assert sum(int(x.split('\t')[5]) for x in r1)==640
assert sum(int(x.split('\t')[16]) for x in aa)==960
assert sum(int(x.split('\t')[15]) for x in r1)==32
assert sum(int(x.split('\t')[17]) for x in r1)==32
assert sum(int(x.split('\t')[18]) for x in r1)==32
assert Counter(int(x.split('\t')[0]) for x in aa)=={0:128,1:128}
assert Counter(int(x.split('\t')[0]) for x in r1)=={0:32,1:32,2:32,3:32}
for root in ('aaec_aaf6','reg59f7'):
 assert digest(root+'-native.tsv')==digest(root+'-current.tsv')==digest(root+'-ghidra.tsv')==digest(root+'-native-repeat.tsv')
st=json.loads((p/"static/summary.json").read_text())
assert st["original_direct_Rn_to_DPTR0_half_word_writer_sites"]==150
assert st["original_three_root_direct_call_sum"]==80
result={
 "scope":"original W2 R6/R7 and R1/R2 register-derived DPTR0 SFR82/83 code/data paths, native old/current vs actual original Ghidra12.2 P-code",
 "original_code_sha256":st["original_code_sha256"],
 "original_pcode_sha256":st["original_pcode_sha256"],
 "original_cfg_sha256":st["original_cfg_sha256"],
 "classified_direct_Rn_to_DPL_DPH_writer_sites":150,
 "original_AAEC_R6R7_fill_calls":66,
 "original_AAF6_R6R7_fill_calls":4,
 "original_59F7_R1R2_read_calls":10,
 "source_three_root_direct_callers":80,
 "original_AAEC_AAF6_native_cases":256,
 "original_AAEC_AAF6_Ghidra_actual_Pcode_cases":256,
 "original_AAEC_AAF6_machine_steps_per_engine":3904,
 "original_AAEC_AAF6_selected_DPTR0_writes":480,
 "original_AAEC_AAF6_selected_DPTR1_writes":480,
 "original_AAEC_AAF6_full_trace_sha256":digest("aaec_aaf6-native.tsv"),
 "original_59F7_native_cases":128,
 "original_59F7_Ghidra_actual_Pcode_cases":128,
 "original_59F7_machine_steps_per_engine":640,
 "original_59F7_XDATA_read_cases":32,
 "original_59F7_CODE_read_cases":32,
 "original_59F7_IRAM_read_cases":32,
 "original_59F7_unknown_MOVX_R1_frontier_cases":32,
 "original_59F7_full_trace_sha256":digest("reg59f7-native.tsv"),
 "original_total_native_cases":384,
 "original_total_Ghidra_Pcode_cases":384,
 "original_total_machine_steps_per_engine":4544,
 "all_three_engines_full_state_exact":True,
 "original_native_repeated_exact":True,
 "original_DPTR0_direct_Rn_vs_effective_selected_DPTR_difference_qualified":True,
 "original_59F7_5A07_Movx_at_R1_executed":False,
 "original_59F7_5A07_real_paged_XDATA_hardware_semantics":"unproved",
 "negative_controls_rejected":[
  "AAEC/AAF6 original native wrong expected output XDATA",
  "AAEC/AAF6 original Ghidra wrong expected output XDATA",
  "59F7 original native wrong expected MOVX ACC",
  "59F7 original Ghidra wrong expected MOVX ACC"
 ],
 "limitations":[
  "Source entry PCs, register values, DPS selection, IE and XDATA are synthetic; no natural original root/caller/ROM/ISR admission or actual firmware execution path proven.",
  "When original AAEC/AAF6 are entered at DPS1, DPH/DPL SFR82/83 direct writes do NOT select target DPTR1 under experimental 8051 dual-DPTR ISA; actual MOVX fills synthetic DPTR1 instead. No proof real original caller ever invokes while DPS1.",
  "R3=FE original 5A07 MOVX @R1 is not executed and no unqualified page/port source is inferred; stop at exact original instruction frontier.",
  "150 direct original MOV DPH/DPL,Rn sites do not exhaust dynamic DPTR sources across call/ROM, immediate constants or prior nonliteral SFR writes.",
  "Original logical W2 CODE 57189-byte fixed Ghidra classified window only, not separate 65520-byte EMU original archive logical view; no physical USB/SATA/data integrity/firmware qualified."
 ]
}
(p/"summary.json").write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
print("W2_Rn_DPTR_ORIGINAL_DIFFERENTIAL_PASS native_cases=384 Ghidra_cases=384 native_steps=4544 MOVX_writes=960 59F7_5A07_frontiers=32 negative_controls=4")
PY
