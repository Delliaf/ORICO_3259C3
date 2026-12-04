#!/bin/sh
# Offline owner-original W2 vector0003 to 976A and 97CE five POP epilogue
# stopping BEFORE 97D8 RETI, because the manually seeded CPU vector does not
# possess a real active interrupt controller. Original DPTR0 vs DPTR1 under
# DPS0/1 is tested separately in actual Ghidra P-code and old/current native.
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
    "$N/cpu.c" "$D/original_w2_0003_irq_reti_frontier_native.c" -o "$T/native"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$L" \
    "$L/cpu.c" "$D/original_w2_0003_irq_reti_frontier_native.c" -o "$T/current-emu"
"$T/native" "$CODE" "$T/native.tsv" >"$T/native.log"
grep -F 'ORIGINAL_W2_IRQ0003_RETI_FRONTIER_NATIVE_PASS cases=64 steps=1408 halted_before_RETI=64 dps1_DPTR1_clobbered=32' "$T/native.log"
"$T/current-emu" "$CODE" "$T/current-emu.tsv" >"$T/current-emu.log"
grep -F 'ORIGINAL_W2_IRQ0003_RETI_FRONTIER_NATIVE_PASS cases=64 steps=1408 halted_before_RETI=64 dps1_DPTR1_clobbered=32' "$T/current-emu.log"
cmp "$T/native.tsv" "$T/current-emu.tsv"
export GHIDRA_HEADLESS_MAXMEM=768M
"$G/support/analyzeHeadless" "$T/projects" irq0003_reti_frontier -import "$CODE" \
 -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default -noanalysis \
 -max-cpu 1 -scriptPath "$D" -postScript OriginalW2IRQ0003ReturnFrontierReplay.java "$T/ghidra.tsv" \
 -deleteProject >"$T/ghidra.log" 2>&1
grep -F 'ORIGINAL_W2_IRQ0003_RETI_FRONTIER_GHIDRA_PASS cases=64 steps=1408 halted_before_RETI=64 dps1_DPTR1_clobbered=32' "$T/ghidra.log"
cmp "$T/native.tsv" "$T/ghidra.tsv"
"$T/native" "$CODE" "$T/native-repeat.tsv" >"$T/native-repeat.log"
cmp "$T/native.tsv" "$T/native-repeat.tsv"
if "$T/native" "$CODE" "$T/native-bad.tsv" --bad-oracle >"$T/native-bad.log" 2>&1;then
 echo "native invalid saved DPH0 oracle falsely accepted" >&2;exit 1
fi
grep -F 'ORIGINAL_IRQ_RETURN_IRAM_MISMATCH bank=0' "$T/native-bad.log" >/dev/null
"$G/support/analyzeHeadless" "$T/projects" irq0003_reti_bad -import "$CODE" \
 -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default -noanalysis \
 -max-cpu 1 -scriptPath "$D" -postScript OriginalW2IRQ0003ReturnFrontierReplay.java "$T/ghidra-bad.tsv" \
 --bad-oracle -deleteProject >"$T/ghidra-bad.log" 2>&1
grep -F 'W2_IRQ0003_FRONTIER_GHIDRA_FAIL full original IRAM' "$T/ghidra-bad.log" >/dev/null
if grep -q 'ORIGINAL_W2_IRQ0003_RETI_FRONTIER_GHIDRA_PASS' "$T/ghidra-bad.log";then
 echo "Ghidra invalid saved DPH0 oracle falsely accepted" >&2;exit 1
fi
python3 -B - "$T" <<'PY'
import hashlib,json,sys
from pathlib import Path
from collections import Counter
p=Path(sys.argv[1])
digest=lambda name: hashlib.sha256((p/name).read_bytes()).hexdigest()
raw=(p/'native.tsv').read_text().splitlines()
assert len(raw)==64
assert len({tuple(x.split('\t')[:4]) for x in raw})==64
assert all(len(x.split('\t'))==18 and len(x.split('\t')[-1])==512 for x in raw)
assert sum(int(x.split('\t')[4]) for x in raw)==1408
assert digest("native.tsv")==digest("ghidra.tsv")==digest("current-emu.tsv")==digest("native-repeat.tsv")
dps1=[x.split('\t') for x in raw if x.split('\t')[1]=='1']
dps0=[x.split('\t') for x in raw if x.split('\t')[1]=='0']
assert len(dps0)==len(dps1)==32
assert all(x[11]=='7654' for x in dps0)
assert all(x[11]=='000F' for x in dps1)
assert all(x[10]=='1234' and x[5]=='97D8' and x[9]=='A2' for x in dps0+dps1)
result={
 "scope":"original W2 vector0003 -> 976A five saved registers, zero synthetic status000E/000F, original 97CE five POP restore, stop BEFORE unqualified 97D8 RETI",
 "original_code_sha256":"2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54",
 "older_emu_core_commit":"32d3483d59658f67408b1e9a729ee06882918d6b",
 "latest_emu_core_commit":"6d72e43f32a6208863150f9d0f86091536621997",
 "original_vector_pc":"0003",
 "original_handler_pc":"976A",
 "original_epilogue_pc":"97CE",
 "original_RETI_frontier_pc":"97D8",
 "original_RETI_executed":False,
 "original_irq_event_source":"NOT selected by actual peripheral or modeled IRQ controller",
 "native_original_cases":64,
 "Ghidra_original_cases":64,
 "original_machine_steps_per_engine":1408,
 "all_three_original_CPU_traces_equal":True,
 "original_native_replay_exact":True,
 "original_trace_sha256":digest("native.tsv"),
 "all_256_IRAM_bytes_compared":True,
 "registers_compared":["ACC","B","PSW","SP","DPTR0","DPTR1","DPS"],
 "DPS0_preserved_DPTR0_and_DPTR1_cases":32,
 "DPS1_restored_DPTR0_but_modified_DPTR1_cases":32,
 "DPS1_final_DPTR1":"000F",
 "original_DPTR0_restored":"1234",
 "negative_controls_rejected":["native wrong saved DPH byte expected","Ghidra wrong saved DPH byte expected"],
 "limitations":[
  "Both original IRQ source and interrupted caller stack are synthetic. NO 97D8 RETI executed because no physical/active interrupt context is modeled.",
  "DPS1 is an explicitly chosen initial condition; natural ISR admission with DPS1 not proven and this conditional ABI difference does NOT prove a production data corruption incident.",
  "Original logical W2 CODE 0000..DF64 only; no physical XDATA000F or silicon register semantics proven.",
  "No target C source equivalence, hardware/SATA/USB/disk/rail/firmware qualified."
 ]
}
(p/'summary.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
print("W2_IRQ0003_ORIGINAL_DPTR_ABI_FRONTIER_PASS cases=64 original_steps=1408 dps1_clobber=32 mutants=2")
PY
