#!/bin/sh
# Owner-private original W2: 13 original literal000F DPTR anchors, five
# original literal/sequential writer paths, mirror vs W1C counterfactual.
# Only RAM mirror original CPU is independently executable via Ghidra P-code;
# the separate W1C CPU bus is a hypothesis, NOT a silicon status measurement.
set -eu
[ "$#" -eq 5 ] || { echo "usage: $0 GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_OLDER_EMU_CORE PINNED_CURRENT_EMU_CORE NEW_PRIVATE_OUTPUT" >&2; exit 2; }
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
python3 -B "$D/original_w2_status000f_literal_provenance.py" "$S" --out "$T/static" >"$T/static.log"
grep -F 'W2_STATUS000F_ORIGINAL_LITERAL_SOURCE_CENSUS_PASS anchors=13 classified=13 writes=5 MOVX_total=3012' "$T/static.log"
python3 -B "$D/original_w2_status000f_literal_provenance.py" "$S" --out "$T/static-repeat" >"$T/static-repeat.log"
cmp "$T/static/summary.json" "$T/static-repeat/summary.json"
cmp "$T/static/private-source-evidence.json" "$T/static-repeat/private-source-evidence.json"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" \
    "$N/cpu.c" "$D/original_w2_status000f_writers_native.c" -o "$T/native"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$L" \
    "$L/cpu.c" "$D/original_w2_status000f_writers_native.c" -o "$T/current-emu"
"$T/native" "$CODE" "$T/native.tsv" >"$T/native.log"
grep -F 'ORIGINAL_W2_STATUS000F_WRITERS_NATIVE_PASS cases=640 steps=2944 mirror=320 w1c=320 writes=896' "$T/native.log"
"$T/current-emu" "$CODE" "$T/current-emu.tsv" >"$T/current-emu.log"
grep -F 'ORIGINAL_W2_STATUS000F_WRITERS_NATIVE_PASS cases=640 steps=2944 mirror=320 w1c=320 writes=896' "$T/current-emu.log"
cmp "$T/native.tsv" "$T/current-emu.tsv"
export GHIDRA_HEADLESS_MAXMEM=768M
"$G/support/analyzeHeadless" "$T/projects" original_writers -import "$CODE" \
  -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
  -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2Status000FWritersReplay.java "$T/ghidra.tsv" \
  -deleteProject >"$T/ghidra.log" 2>&1
grep -F 'ORIGINAL_W2_STATUS000F_WRITERS_GHIDRA_PASS cases=320 steps=1472 RAM_mirror_writes=448' "$T/ghidra.log"
"$T/native" "$CODE" "$T/native-repeat.tsv" >"$T/native-repeat.log"
cmp "$T/native.tsv" "$T/native-repeat.tsv"
# Two independent wrong XDATA oracles intentionally rejected.
if "$T/native" "$CODE" "$T/native-bad.tsv" --bad-oracle >"$T/native-bad.log" 2>&1;then
 echo "native invalid status register oracle falsely accepted" >&2;exit 1
fi
grep -F 'ORIGINAL_WRITER_XDATA_ORACLE_MISMATCH writer=0' "$T/native-bad.log" >/dev/null
"$G/support/analyzeHeadless" "$T/projects" original_writers_bad -import "$CODE" \
  -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
  -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2Status000FWritersReplay.java "$T/ghidra-bad.tsv" \
  --bad-oracle -deleteProject >"$T/ghidra-bad.log" 2>&1
grep -F 'W2_STATUS000F_WRITER_GHIDRA_FAIL original XDATA model site 3' "$T/ghidra-bad.log" >/dev/null
if grep -q 'ORIGINAL_W2_STATUS000F_WRITERS_GHIDRA_PASS' "$T/ghidra-bad.log";then
 echo "Ghidra invalid status register oracle falsely accepted" >&2;exit 1
fi
python3 -B - "$T" <<'PY'
import hashlib,json,sys
from pathlib import Path
from collections import Counter
p=Path(sys.argv[1])
digest=lambda name: hashlib.sha256((p/name).read_bytes()).hexdigest()
original=(p/'native.tsv').read_text().splitlines()
g=(p/'ghidra.tsv').read_text().splitlines()
assert len(original)==640 and len(g)==320
assert len({tuple(x.split('\t')[:6]) for x in original})==640
assert all(len(x.split('\t'))==24 and len(x.split('\t')[-1])==512 for x in original)
assert all(len(x.split('\t'))==24 and len(x.split('\t')[-1])==512 for x in g)
mirror=[x for x in original if x.split('\t')[5]=='0']
w1c=[x for x in original if x.split('\t')[5]=='1']
assert len(mirror)==len(w1c)==320
assert g==mirror,"original Ghidra vs native RAM mirror full architecture differs"
assert sum(int(x.split('\t')[6]) for x in original)==2944
assert sum(int(x.split('\t')[6]) for x in mirror)==1472
assert sum(int(x.split('\t')[16]) for x in original)==896
assert sum(int(x.split('\t')[16]) for x in mirror)==448
assert digest("native.tsv")==digest("current-emu.tsv")==digest("native-repeat.tsv")
differing=0;identical=0;only_xdata=True
for ma,wa in zip(mirror,w1c):
 m=ma.split('\t');w=wa.split('\t')
 assert m[:5]==w[:5] and m[5]=='0' and w[5]=='1'
 for i in list(range(6,19))+[23]:
  assert m[i]==w[i],("CPU-or-IRAM wrongly changed by XDATA semantics",i)
 if m[19:23]!=w[19:23]:differing+=1
 else:identical+=1
assert (differing,identical)==(256,64),(differing,identical)
summary=json.loads((p/'static/summary.json').read_text())
assert summary["literal_dptr_000f_anchor_count"]==13
assert summary["original_movx_at_dptr_acc_writer_starts"]==3012
assert summary["bounded_linear_dptr_forward_candidate_sites"]==5
res={
 "scope":"original W2 selected literal XDATA000F source writers: native and Ghidra RAM mirror versus native-only hypothetical W1C",
 "original_code_sha256":summary["original_code_sha256"],
 "original_w2_code_length":summary["logical_w2_code_len"],
 "owner_original_ghidra_pcode_sha256":summary["original_ghidra_pcode_sha256"],
 "original_classified_instruction_starts":summary["original_classified_instruction_starts"],
 "literal_DPTR_000F_anchor_count":13,
 "all_13_anchor_instruction_starts_confirmed":True,
 "total_original_classified_MOVX_DPTR_A_writers":3012,
 "five_selected_000F_writer_pcs":summary["qualified_selected_000f_write_sites"],
 "counterfactual_models":["RAM-mirror","hypothetical write-one-to-clear"],
 "original_native_cases_total":640,
 "independent_original_Ghidra_RAM_mirror_cases":320,
 "original_native_case_steps":2944,
 "independent_Ghidra_mirror_case_steps":1472,
 "original_native_total_MOVX_writes":896,
 "original_Ghidra_RAM_mirror_MOVX_writes":448,
 "original_CPU_RAM_mirror_native_vs_Ghidra_full_state_equal":True,
 "old_and_latest_native_emu_full_state_equal":True,
 "old_native_repeat_exact":True,
 "RAM_mirror_native_and_original_Ghidra_trace_sha256":hashlib.sha256(('\n'.join(mirror)+'\n').encode()).hexdigest(),
 "all_native_two_model_trace_sha256":digest("native.tsv"),
 "counterfactual_status_models_differ_in_XDATA_cases":differing,
 "counterfactual_status_models_same_in_XDATA_cases":identical,
 "CPU_registers_and_full_256_IRAM_same_across_two_XDATA_models":True,
 "negative_controls_rejected":["native wrong XDATA000F expected byte","Ghidra wrong XDATA000F expected byte"],
 "original_source_inventory_twice_byte_exact":True,
 "original_source_inventory_private_sha256":summary["private_original_provenance_sha256"],
 "real_MMIO000F_semantics":"unproved",
 "natural_reset_IRQ_status_producer":"unproved",
 "limitations":[
  "Original private W2 CODE logical range 0000..DF64 only; the larger padded/archive W2 copy was not used for a complete negative scan.",
  "Independent Ghidra validates RAM-mirror only; W1C is native counterfactual and NOT physically measured.",
  "All five entry PCs explicitly synthetic; 7144/9166 conditional outcomes tested, but no real clock/IRQ/scheduler entry provenance.",
  "Bounded 35-instruction linear DPTR scan can miss call/indirect/ROM/interrupted or dynamic-DPTR aliases; 3012 original classified MOVX writer starts remain possible until individually classified.",
  "No real physical XDATA000F.bit4 source, register side effect/ack, data integrity/power or NAS Edition release qualified."
 ]
}
(p/'summary.json').write_text(json.dumps(res,sort_keys=True,indent=2)+'\n')
print("W2_STATUS000F_FIVE_WRITERS_DIFFERENTIAL_PASS native=640 Ghidra=320 steps=2944 split256/64 negative_controls=2")
PY
