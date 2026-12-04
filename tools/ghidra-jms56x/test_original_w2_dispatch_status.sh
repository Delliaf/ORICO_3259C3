#!/bin/sh
# Owner-private original W2 DADF producer -> manually selected 7CD0 scheduler
# -> 5AE6 JMP @A+DPTR -> C746 -> LCALL 70A1 software status.
# Actual natural scheduler/IRQ admission and physical status source UNPROVEN.
set -eu
[ "$#" -eq 5 ] || { echo "usage: $0 GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_OLDER_EMU_CORE PINNED_CURRENT_EMU_CORE FRESH_PRIVATE_OUTPUT" >&2; exit 2; }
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
    "$N/cpu.c" "$D/original_w2_dispatch_status_native.c" -o "$T/native"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$L" \
    "$L/cpu.c" "$D/original_w2_dispatch_status_native.c" -o "$T/current-emu"
"$T/native" "$CODE" "$T/native.tsv" >"$T/native.log"
grep -F 'ORIGINAL_W2_DISPATCH_STATUS_NATIVE_PASS cases=128 steps=4224 sources=128 computed=128' "$T/native.log"
"$T/current-emu" "$CODE" "$T/current-emu.tsv" >"$T/current-emu.log"
grep -F 'ORIGINAL_W2_DISPATCH_STATUS_NATIVE_PASS cases=128 steps=4224 sources=128 computed=128' "$T/current-emu.log"
cmp "$T/native.tsv" "$T/current-emu.tsv"
export GHIDRA_HEADLESS_MAXMEM=768M
"$G/support/analyzeHeadless" "$T/projects" original_dispatch -import "$CODE" \
  -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
  -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2DispatchStatusReplay.java "$T/ghidra.tsv" \
  -deleteProject >"$T/ghidra.log" 2>&1
grep -F 'ORIGINAL_W2_DISPATCH_STATUS_GHIDRA_PASS cases=128 steps=4224 sources=128 computed=128' "$T/ghidra.log"
cmp "$T/native.tsv" "$T/ghidra.tsv"
"$T/native" "$CODE" "$T/native-repeat.tsv" >"$T/native-repeat.log"
cmp "$T/native.tsv" "$T/native-repeat.tsv"
if "$T/native" "$CODE" "$T/native-bad.tsv" --bad-oracle >"$T/native-bad.log" 2>&1;then
 echo "native invalid callback effect oracle falsely accepted" >&2;exit 1
fi
grep -F 'ORIGINAL_DISPATCH_IRAM_MISMATCH status=0' "$T/native-bad.log" >/dev/null
"$G/support/analyzeHeadless" "$T/projects" original_dispatch_bad -import "$CODE" \
  -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
  -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2DispatchStatusReplay.java "$T/ghidra-bad.tsv" \
  --bad-oracle -deleteProject >"$T/ghidra-bad.log" 2>&1
grep -F 'W2_DISPATCH_STATUS_GHIDRA_FAIL full 256B original IRAM' "$T/ghidra-bad.log" >/dev/null
if grep -q 'ORIGINAL_W2_DISPATCH_STATUS_GHIDRA_PASS' "$T/ghidra-bad.log";then
 echo "Ghidra invalid callback effect oracle falsely accepted" >&2;exit 1
fi
python3 -B - "$T" <<'PY'
import hashlib,json,sys
from pathlib import Path
from collections import Counter
p=Path(sys.argv[1])
digest=lambda name: hashlib.sha256((p/name).read_bytes()).hexdigest()
raw=(p/'native.tsv').read_text().splitlines()
assert len(raw)==128
keys={tuple(x.split('\t')[:4]) for x in raw}
assert len(keys)==128
assert sum(int(x.split('\t')[4]) for x in raw)==4224
assert all(len(x.split('\t'))==23 and len(x.split('\t')[-1])==512 and int(x.split('\t')[5])==6 for x in raw)
counts=Counter(int(x.split('\t')[0]) for x in raw)
assert counts=={0:64,1:64}
assert digest('native.tsv')==digest('ghidra.tsv')==digest('native-repeat.tsv')==digest('current-emu.tsv')
result={
 "scope":"original W2 DADF actual producer then manually selected 7CD0; real 5AE6 computed callback to C746 and nested original 70A1/714E software status, no natural physical IRQ",
 "original_code_sha256":"2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54",
 "older_emu_core_commit":"32d3483d59658f67408b1e9a729ee06882918d6b",
 "latest_emu_core_commit":"9ea371f10fcbf415db8ae0e654b18352d83527db",
 "original_producer_CPU_PC":"DADF",
 "manually_admitted_scheduler_PC":"7CD0",
 "real_original_computed_dispatch_sequence":["7CD0 IRAM68:69 -> 66:67","7CD6 R2:R1","7CDA LCALL5AE6","5AEB JMP @A+DPTR","C746 original callback read XDATA7E20=5A","C768 LCALL70A1 nested"],
 "status_fixture":[0,1],"cases":128,
 "exact_original_DADF_sources":128,
 "exact_original_computed_callbacks":128,
 "original_machine_steps_per_engine":4224,
 "original_native_ghidra_latest_emu_full_state_equal":True,
 "original_native_repeated_exact":True,
 "original_architecture_trace_sha256":digest('native.tsv'),
 "registers_compared":["ACC","B","PSW","SP","DPTR0","DPTR1","DPS"],
 "iram_bytes_per_case":256,
 "xdata_observation_sites":["7E20","000F"],
 "negative_controls_rejected":["native wrong callback pointer oracle","Ghidra wrong callback pointer oracle"],
 "boundary_executed_after_stop":False,
 "target_C_source_compiled":False,
 "limitations":[
  "PC/SP scheduler admission at7CD0 intentionally chosen after original DADF source return; original device reset or IRQ/scheduler event not proven.",
  "DPSEL0 only; computed JMP with DPS1 would not execute the same C746 target. No general DPS1 or stack overlap claim.",
  "Status XDATA000F=0 or1 is provided synthetically; no actual status source/device clock/IRQ proof.",
  "Status1 stops before DCD9, leaving two original nested frames; status0 naturally returns via C76B and stops at original 7CDD.",
  "No real second-dispatch D2DB, physical USB/SATA/reconnect/power/disk or safe firmware/target source ABI proof."
 ]
}
(p/'summary.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
print("W2_DISPATCH_STATUS_ORIGINAL_DIFFERENTIAL_PASS cases=128 original_steps=4224 computed=128 mutants_rejected=2")
PY
