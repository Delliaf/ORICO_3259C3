#!/bin/sh
# GHIDRA private original W2 CFG DPTR expansion + actual original CPU vector
# 0003 -> 976A -> read 000E / INC DPTR -> 977E 000F -> 97AC conditional.
# Old/current native CPU and original Ghidra12.2 P-code; no real chip IRQ.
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
python3 -B "$D/original_w2_cfg_dptr_expansion.py" "$S" --out "$T/cfg" >"$T/cfg.log"
grep -F 'W2_CFG_DPTR_EXPANSION_PASS roots 4169 states 24011 hits 5710' "$T/cfg.log"
python3 -B "$D/original_w2_cfg_dptr_expansion.py" "$S" --out "$T/cfg-repeat" >"$T/cfg-repeat.log"
cmp "$T/cfg/summary.json" "$T/cfg-repeat/summary.json"
cmp "$T/cfg/private-cfg-provenance.json" "$T/cfg-repeat/private-cfg-provenance.json"
# Algorithmic negative controls against original instruction bytes: remove
# the single INC DPTR at977D: the original000F alias at977E must disappear.
# Remove 97AC MOVX store: the known000F writer site must disappear. No edited
# firmware is saved or emitted; mutation operates on isolated in-memory bytes.
python3 -B - "$S" <<'PY'
import json,sys
from pathlib import Path
from original_w2_cfg_dptr_expansion import load_edges,load_writes,expand
from conditional_review import read_plan
p=Path(sys.argv[1])/"owner-decompile.S2gDec/original-plan/w2"
pins=json.loads(Path("original-decompile-results.json").read_text())["views"]["w2"]
code,starts,_=read_plan(p,"w2",pins)
edges,_=load_edges(p/"raw-edges.tsv",starts)
writes=load_writes(p/"export/pcode.tsv",starts)
mut=bytearray(code)
assert mut[0x977d]==0xa3 and mut[0x97ac]==0xf0
mut[0x977d]=0x00
mut_writes=dict(writes)
mut_writes.pop(0x977d,None)  # coherent NOP mutation also removes original INC DPTR P-code write
_,hits,_,_,_=expand(mut,starts,edges,mut_writes)
assert not any(site==0x977e and target==0xf and kind=="read" for root,site,target,kind in hits)
assert any(site==0x977e and target==0xe and kind=="read" for root,site,target,kind in hits)
print("W2_CFG_DPTR_MUTANT_977D_INC_MISSING_REJECTED")
mut=bytearray(code)
mut[0x97ac]=0x00
_,hits,_,_,_=expand(mut,starts,edges,writes)
assert not any(site==0x97ac and target==0xf and kind=="write" for root,site,target,kind in hits)
print("W2_CFG_DPTR_MUTANT_97AC_WRITER_MISSING_REJECTED")
PY
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" \
    "$N/cpu.c" "$D/original_w2_0003_irq_status_native.c" -o "$T/native"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$L" \
    "$L/cpu.c" "$D/original_w2_0003_irq_status_native.c" -o "$T/current-emu"
"$T/native" "$CODE" "$T/native.tsv" >"$T/native.log"
grep -F 'ORIGINAL_W2_IRQ0003_NATIVE_PASS cases=192 steps=3552 dynamic_977E_reads=192 conditional_97AC_writes=32' "$T/native.log"
"$T/current-emu" "$CODE" "$T/current-emu.tsv" >"$T/current-emu.log"
grep -F 'ORIGINAL_W2_IRQ0003_NATIVE_PASS cases=192 steps=3552 dynamic_977E_reads=192 conditional_97AC_writes=32' "$T/current-emu.log"
cmp "$T/native.tsv" "$T/current-emu.tsv"
export GHIDRA_HEADLESS_MAXMEM=768M
"$G/support/analyzeHeadless" "$T/projects" original_irq0003 -import "$CODE" \
  -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
  -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2IRQ0003StatusReplay.java "$T/ghidra.tsv" \
  -deleteProject >"$T/ghidra.log" 2>&1
grep -F 'ORIGINAL_W2_IRQ0003_GHIDRA_PASS cases=96 steps=1776 dynamic_977E_reads=96 conditional_97AC_writes=16' "$T/ghidra.log"
"$T/native" "$CODE" "$T/native-repeat.tsv" >"$T/native-repeat.log"
cmp "$T/native.tsv" "$T/native-repeat.tsv"
if "$T/native" "$CODE" "$T/native-bad.tsv" --bad-oracle >"$T/native-bad.log" 2>&1;then
 echo "native invalid status 000F shadow oracle falsely accepted" >&2;exit 1
fi
grep -F 'ORIGINAL_IRQ0003_IRAM_ORACLE_MISMATCH si=1' "$T/native-bad.log" >/dev/null
"$G/support/analyzeHeadless" "$T/projects" original_irq0003_bad -import "$CODE" \
  -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
  -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2IRQ0003StatusReplay.java "$T/ghidra-bad.tsv" \
  --bad-oracle -deleteProject >"$T/ghidra-bad.log" 2>&1
grep -F 'W2_IRQ0003_GHIDRA_FAIL full nested original IRAM' "$T/ghidra-bad.log" >/dev/null
if grep -q 'ORIGINAL_W2_IRQ0003_GHIDRA_PASS' "$T/ghidra-bad.log";then
 echo "Ghidra invalid status shadow oracle falsely accepted" >&2;exit 1
fi
python3 -B - "$T" <<'PY'
import hashlib,json,sys
from pathlib import Path
from collections import Counter
p=Path(sys.argv[1])
digest=lambda name: hashlib.sha256((p/name).read_bytes()).hexdigest()
original=(p/'native.tsv').read_text().splitlines()
g=(p/'ghidra.tsv').read_text().splitlines()
assert len(original)==192 and len(g)==96
assert len({tuple(x.split('\t')[:5]) for x in original})==192
assert all(len(x.split('\t'))==21 and len(x.split('\t')[-1])==512 for x in original)
assert all(len(x.split('\t'))==21 and len(x.split('\t')[-1])==512 for x in g)
mirror=[x for x in original if x.split('\t')[4]=='0']
w1c=[x for x in original if x.split('\t')[4]=='1']
assert len(mirror)==len(w1c)==96
assert g==mirror,"original Ghidra vs native vector and DPTR INC alias state differ"
assert sum(int(x.split('\t')[5]) for x in original)==3552
assert sum(int(x.split('\t')[5]) for x in mirror)==1776
assert sum(int(x.split('\t')[17]) for x in original)==32
assert sum(int(x.split('\t')[17]) for x in mirror)==16
assert digest("native.tsv")==digest("current-emu.tsv")==digest("native-repeat.tsv")
differing=0;identical=0
for ma,wa in zip(mirror,w1c):
 m=ma.split('\t');w=wa.split('\t')
 assert m[:4]==w[:4] and m[4]=='0' and w[4]=='1'
 for i in list(range(5,19))+[20]:
  assert m[i]==w[i],("original CPU or IRAM differs without reread",i)
 if m[19]!=w[19]:differing+=1
 else:identical+=1
assert (differing,identical)==(16,80),(differing,identical)
cfg=json.loads((p/'cfg/summary.json').read_text())
assert cfg["original_literal_mov_dptr_immediate_roots"]==4169
assert cfg["possible_original_xdata_000f_write_sites"]==["714D","916F","97AC","CEA1","DB86"]
assert "977E" in cfg["possible_original_xdata_000f_read_sites"]
assert cfg["original_pcode_dptr_dps_writer_instruction_starts"]==6249
result={
 "scope":"original W2 vector0003 LJMP976A: actual original push register prologue, literal000E read, A3 increment selected DPTR then dynamic 977E XDATA000F read, conditional original 97AC write",
 "original_code_sha256":cfg["original_code_sha256"],
 "original_pcode_sha256":cfg["original_pcode_sha256"],
 "original_cfg_sha256":cfg["original_cfg_sha256"],
 "cfg_original_literal_DPTR_roots":4169,
 "cfg_original_candidate_states":cfg["per_root_candidate_states_visited"],
 "cfg_unique_software_xdata_targets":cfg["unique_possible_target_addresses"],
 "cfg_possible_original_000f_reads":cfg["possible_original_xdata_000f_read_sites"],
 "cfg_possible_original_000f_writes":cfg["possible_original_xdata_000f_write_sites"],
 "cfg_original_pcode_dptr_write_sites":6249,
 "cfg_mutants_detected":["977D A3->00 loses effective000F 977E read, retains effective000E read",
                          "97AC F0->00 removes effective000F writer"],
 "owner_original_status_candidates":["00","01","10","20","11","FF"],
 "original_irq_vector_address":"0003",
 "original_irq_handler_address":"976A",
 "original_dynamic_effective_000f_read_site":"977E",
 "original_conditional_000f_write_site":"97AC",
 "original_hardware_IRQ_source":"unproved",
 "original_native_total_cases":192,
 "independent_original_Ghidra_RAM_mirror_cases":96,
 "original_native_machine_steps_total":3552,
 "original_Ghidra_machine_steps":1776,
 "original_dynamic_977E_read_count_native":192,
 "original_conditional_97AC_write_count_native":32,
 "original_CPU_RAM_mirror_native_vs_Ghidra_full_state_equal":True,
 "old_and_latest_native_emu_full_state_equal":True,
 "old_native_repeat_exact":True,
 "RAM_mirror_native_and_original_Ghidra_trace_sha256":hashlib.sha256(('\n'.join(mirror)+'\n').encode()).hexdigest(),
 "all_native_two_model_trace_sha256":digest("native.tsv"),
 "counterfactual_status_models_differ_after_97AC_cases":differing,
 "counterfactual_status_models_same_cases":identical,
 "CPU_registers_stack_and_full_256_IRAM_same_across_two_XDATA_models":True,
 "negative_controls_rejected":["native wrong shadow IRAM33 expected byte",
                               "Ghidra wrong shadow IRAM33 expected byte"],
 "original_vector_0003_entry_is_synthetic":True,
 "original_8051_PC_and_prologue_stack_actually_executed":True,
 "original_irq_return_RETI_executed":False,
 "target_C_source_compiled":False,
 "limitations":[
  "Original vector PC0003 selected by test and interrupted caller PC/stack seeded; no physical IRQ/IE source or full ISR and RETI admission inferred.",
  "Original tested original ISR prologue saves ACC/B/DPH/DPL/PSW and selects bank1, but stops before DE95/CE9C/DCE4 and unqualified 97B4 tail.",
  "Ghidra independently validates RAM mirror only, native W1C model remains counterfactual, actual physical XDATA000F and 000E semantics unknown.",
  "Original 57189-byte W2 Ghidra logical CODE window only and conservative CFG may-provenance; dynamic DPTR aliases through calls, ROM, SFR, or IRQ may be missed.",
  "No flashed firmware, real USB/SATA/power/disk or target C ABI/release qualification."
 ]
}
(p/'summary.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
print("W2_IRQ0003_DYNAMIC_DPTR_ORIGINAL_DIFFERENTIAL_PASS native=192 Ghidra=96 steps=3552 dynamic_reads=192 original_writes=32 mutants=4")
PY
