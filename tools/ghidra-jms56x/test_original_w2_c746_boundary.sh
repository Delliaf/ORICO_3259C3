#!/bin/sh
# Owner-private original W2 C746 independent native/Ghidra replay.
# Stops BEFORE unknown C753 helper, C763 UART, C768 status/return semantics.
# No firmware image, natural event ingress or hardware device I/O.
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
    "$N/cpu.c" "$D/original_w2_c746_native.c" -o "$T/native"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$L" \
    "$L/cpu.c" "$D/original_w2_c746_native.c" -o "$T/current-emu"
"$T/native" "$CODE" "$T/native.tsv" >"$T/native.log"
grep -F 'ORIGINAL_W2_C746_NATIVE_PASS paths=3 cases=384 steps=2176' "$T/native.log"
export GHIDRA_HEADLESS_MAXMEM=768M
"$G/support/analyzeHeadless" "$T/projects" c746_pcode -import "$CODE" \
  -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
  -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2C746Replay.java "$T/ghidra.tsv" \
  -deleteProject >"$T/ghidra.log" 2>&1
grep -F 'ORIGINAL_W2_C746_GHIDRA_PASS paths=3 cases=384 steps=2176' "$T/ghidra.log"
cmp "$T/native.tsv" "$T/ghidra.tsv"
"$T/native" "$CODE" "$T/native-repeat.tsv" >"$T/native-repeat.log"
cmp "$T/native.tsv" "$T/native-repeat.tsv"
"$T/current-emu" "$CODE" "$T/current-emu.tsv" >"$T/current-emu.log"
grep -F 'ORIGINAL_W2_C746_NATIVE_PASS paths=3 cases=384 steps=2176' "$T/current-emu.log"
cmp "$T/native.tsv" "$T/current-emu.tsv"
# Independently wrong IRAM oracle expected states must be rejected.
if "$T/native" "$CODE" "$T/native-bad.tsv" --bad-oracle >"$T/native-bad.log" 2>&1;then
 echo "native invalid C746 oracle falsely accepted" >&2;exit 1
fi
grep -F 'W2_C746_NATIVE_FAIL full IRAM independent oracle' "$T/native-bad.log" >/dev/null
"$G/support/analyzeHeadless" "$T/projects" c746_pcode_bad -import "$CODE" \
  -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
  -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2C746Replay.java "$T/ghidra-bad.tsv" \
  --bad-oracle -deleteProject >"$T/ghidra-bad.log" 2>&1
grep -F 'ORIGINAL_W2_C746_GHIDRA_FAIL full 256-byte IRAM oracle' "$T/ghidra-bad.log" >/dev/null
if grep -q 'ORIGINAL_W2_C746_GHIDRA_PASS' "$T/ghidra-bad.log";then
 echo "Ghidra invalid C746 oracle falsely accepted" >&2;exit 1
fi
python3 -B - "$T" <<'PY'
import hashlib,json,sys
from pathlib import Path
p=Path(sys.argv[1])
digest=lambda name: hashlib.sha256((p/name).read_bytes()).hexdigest()
raw=(p/'native.tsv').read_text().splitlines()
assert len(raw)==384
keys={tuple(x.split('\t')[:5]) for x in raw}
assert len(keys)==384
assert sum(int(x.split('\t')[5]) for x in raw)==2176
assert all(len(x.split('\t'))==25 and len(x.split('\t')[-1])==512 for x in raw)
assert digest('native.tsv')==digest('ghidra.tsv')==digest('native-repeat.tsv')==digest('current-emu.tsv')
result={
 "scope":"original W2 C746 bounded software branch fronts, native/current EMU/Ghidra original 8051 CPU and XDATA, no helper continuation",
 "original_code_sha256":"2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54",
 "older_emu_core_commit":"32d3483d59658f67408b1e9a729ee06882918d6b",
 "latest_emu_core_commit":"ef74883c9febd9d6a8fac320f840cd75593b11ab",
 "original_entry_CPU_PC_hex":"C746",
 "paths":[
  "7E20=0 => SETB software bit07, XDATA346C=01; stop before C753 LCALL D5DA",
  "7E20=5A and bit72 clear => IRAM68:69=D2DB; stop before C763 UART staging",
  "7E20=5A and bit72 set => leave pointer unchanged; stop before C768 LCALL 70A1"
 ],
 "cases":384,"original_machine_steps_per_engine":2176,
 "original_native_ghidra_latest_emu_full_state_equal":True,
 "original_native_repeated_exact":True,
 "original_architecture_trace_sha256":digest('native.tsv'),
 "registers_compared":["ACC","B","PSW","SP","DPTR0","DPTR1","DPS"],
 "iram_bytes_per_case":256,
 "xdata_observation_sites":["7E20","346C","7E1F","7E21","346B","346D"],
 "negative_controls_rejected":["native wrong software bit07 oracle","Ghidra wrong software bit07 oracle"],
 "boundary_executed_after_stop":False,
 "target_C_source_compiled":False,
 "limitations":[
  "Entry at C746 selected explicitly in synthetic fixture; no real original scheduler/IRQ or C746 producer ingress proved.",
  "Stops before original C753 D5DA, C763 UART and C768 70A1; no callback delivery/completion or status source proof.",
  "XDATA addresses and values software fixtures, not independently identified physical MMIO or bus read/write timing.",
  "No decompiled source C equivalence, target ABI, firmware image or data integrity/release approval."
 ]
}
(p/'summary.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
print("W2_C746_ORIGINAL_BOUNDARY_DIFFERENTIAL_PASS paths=3 cases=384 original_steps=2176 mutants_rejected=2")
PY
