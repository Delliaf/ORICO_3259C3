#!/bin/sh
# Owner-private original W2 B7F2->DB7B original LCALL/write FF/RET/re-read:
# RAM mirror native+Ghidra; hypothetical W1C separate native only.
# No physical USB/status MMIO semantics or IRQ entry proven.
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
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" \
    "$N/cpu.c" "$D/original_w2_b7f2_status_model_native.c" -o "$T/native"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$L" \
    "$L/cpu.c" "$D/original_w2_b7f2_status_model_native.c" -o "$T/current-emu"
"$T/native" "$CODE" "$T/native.tsv" >"$T/native.log"
grep -F 'ORIGINAL_W2_B7F2_NATIVE_PASS cases=128 steps=1728 actual_LCALL_DB7B=96 model_alt_branches=48' "$T/native.log"
"$T/current-emu" "$CODE" "$T/current-emu.tsv" >"$T/current-emu.log"
grep -F 'ORIGINAL_W2_B7F2_NATIVE_PASS cases=128 steps=1728 actual_LCALL_DB7B=96 model_alt_branches=48' "$T/current-emu.log"
cmp "$T/native.tsv" "$T/current-emu.tsv"
export GHIDRA_HEADLESS_MAXMEM=768M
"$G/support/analyzeHeadless" "$T/projects" b7f2_original -import "$CODE" \
  -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
  -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2B7F2StatusModelReplay.java "$T/ghidra.tsv" \
  -deleteProject >"$T/ghidra.log" 2>&1
grep -F 'ORIGINAL_W2_B7F2_GHIDRA_PASS cases=64 steps=864 actual_LCALL_DB7B=48' "$T/ghidra.log"
"$T/native" "$CODE" "$T/native-repeat.tsv" >"$T/native-repeat.log"
cmp "$T/native.tsv" "$T/native-repeat.tsv"
if "$T/native" "$CODE" "$T/native-bad.tsv" --bad-oracle >"$T/native-bad.log" 2>&1;then
 echo "native invalid status model oracle falsely accepted" >&2;exit 1
fi
grep -F 'ORIGINAL_B7F2_XDATA_ORACLE_MISMATCH si=1' "$T/native-bad.log" >/dev/null
"$G/support/analyzeHeadless" "$T/projects" b7f2_original_bad -import "$CODE" \
  -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
  -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2B7F2StatusModelReplay.java "$T/ghidra-bad.tsv" \
  --bad-oracle -deleteProject >"$T/ghidra-bad.log" 2>&1
grep -F 'W2_B7F2_GHIDRA_FAIL XDATA mirror 3' "$T/ghidra-bad.log" >/dev/null
if grep -q 'ORIGINAL_W2_B7F2_GHIDRA_PASS' "$T/ghidra-bad.log";then
 echo "Ghidra invalid status model oracle falsely accepted" >&2;exit 1
fi
python3 -B - "$T" <<'PY'
import hashlib,json,sys
from pathlib import Path
from collections import Counter
p=Path(sys.argv[1])
digest=lambda name: hashlib.sha256((p/name).read_bytes()).hexdigest()
original=(p/'native.tsv').read_text().splitlines()
g=(p/'ghidra.tsv').read_text().splitlines()
assert len(original)==128 and len(g)==64
assert len({tuple(x.split('\t')[:5]) for x in original})==128
assert all(len(x.split('\t'))==23 and len(x.split('\t')[-1])==512 for x in original)
assert all(len(x.split('\t'))==23 and len(x.split('\t')[-1])==512 for x in g)
mirror=[x for x in original if x.split('\t')[4]=='0']
w1c=[x for x in original if x.split('\t')[4]=='1']
assert len(mirror)==len(w1c)==64
assert g==mirror,"original Ghidra vs native RAM mirror full architecture differs"
assert sum(int(x.split('\t')[5]) for x in original)==1728
assert sum(int(x.split('\t')[5]) for x in mirror)==864
assert sum(int(x.split('\t')[16]) for x in original)==96
assert sum(int(x.split('\t')[16]) for x in mirror)==48
assert digest("native.tsv")==digest("current-emu.tsv")==digest("native-repeat.tsv")
differing=0;identical=0;changed_XDATA=0
for ma,wa in zip(mirror,w1c):
 m=ma.split('\t');w=wa.split('\t')
 assert m[:4]==w[:4] and m[4]=='0' and w[4]=='1'
 for i in [5,8,9,10,11,12,13,14,15,16,17,22]:
  assert m[i]==w[i],("original CPU/IRAM discrepancy beyond expected ACC/PC/XDATA",i)
 if m[6]!=w[6]:
  assert (m[6],w[6])==('B829','B803')
  differing+=1
 else:
  assert m[6]==w[6]=='B829'
  identical+=1
 if m[18:22]!=w[18:22]:changed_XDATA+=1
assert (differing,identical,changed_XDATA)==(48,16,48),(differing,identical,changed_XDATA)
res={
 "scope":"original W2 B7F2 conditional bit4 -> LCALL DB7B four FF writes -> RET -> reread XDATA000F -> conditional branch",
 "original_code_sha256":"2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54",
 "older_emu_core_commit":"32d3483d59658f67408b1e9a729ee06882918d6b",
 "latest_emu_core_commit":"a9500d63849bcc38a37e25fb5a384d69c82762b7",
 "original_entry_CPU_PC_hex":"B7F2",
 "original_nested_callee_CPU_PC_hex":"DB7B",
 "original_original_return_to":"B7FC",
 "status_fixture":["00","10","11","FF"],
 "original_native_total_cases":128,
 "original_Ghidra_RAM_mirror_cases":64,
 "original_native_machine_steps_total":1728,
 "original_Ghidra_machine_steps":864,
 "original_nested_LCALL_DB7B_instances_native_both_models":96,
 "original_nested_LCALL_DB7B_instances_Ghidra_mirror":48,
 "RAM_mirror_native_vs_Ghidra_full_architecture_equal":True,
 "old_and_latest_native_emu_full_state_equal":True,
 "old_native_repeat_exact":True,
 "RAM_mirror_original_architecture_trace_sha256":hashlib.sha256(('\n'.join(mirror)+'\n').encode()).hexdigest(),
 "all_native_two_model_trace_sha256":digest("native.tsv"),
 "counterfactual_status_models_choose_different_original_PC":differing,
 "counterfactual_status_models_choose_same_original_PC":identical,
 "counterfactual_status_models_choose_different_XDATA":changed_XDATA,
 "counterfactual_branch_endpoints":{"RAM-mirror":"B829", "W1C when initial bit4 set":"B803"},
 "original_8051_CALL_RET_frames_checked":True,
 "iram_bytes_per_case":256,
 "registers_compared":["ACC","B","PSW","SP","DPTR0","DPTR1","DPS"],
 "negative_controls_rejected":["native wrong XDATA model expected byte","Ghidra wrong XDATA model expected byte"],
 "real_MMIO000F_semantics":"unproved",
 "real_original_IRQ_status_producer":"unproved",
 "limitations":[
  "Original entry B7F2 selected synthetically; no natural trigger/status source, physical W1C or USB/SATA semantics.",
  "Independent Ghidra tests only RAM mirror; W1C is native-only counterfactual and NOT device measurement.",
  "Stops before B803 UART/DCD9 helper and before B829 RET; no full downstream hardware or firmware lifecycle.",
  "Original LCALL DB7B and RET frame are genuine executed 8051 instructions, but no real scheduler/ROM admission proved.",
  "No source-C, target ABI, flash, physical disk/rail/power or NAS Edition release qualification."
 ]
}
(p/'summary.json').write_text(json.dumps(res,sort_keys=True,indent=2)+'\n')
print("W2_B7F2_ORIGINAL_MODEL_BRANCH_DIVERGENCE_PASS native=128 Ghidra=64 divergentPC=48 samePC=16 mutants=2")
PY
