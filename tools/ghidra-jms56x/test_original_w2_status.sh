#!/bin/sh
# Original W2 70A1/714E software status + C746 nested original LCALL path.
# Fully deterministic offline old/current CPU + Ghidra12.2 P-code; no physical
# bus/IRQ/status source. Unknown XDATA5008 denied, never guessed.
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
    "$N/cpu.c" "$D/original_w2_status_native.c" -o "$T/native"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$L" \
    "$L/cpu.c" "$D/original_w2_status_native.c" -o "$T/current-emu"
"$T/native" "$CODE" "$T/native.tsv" >"$T/native.log"
grep -F 'ORIGINAL_W2_STATUS_NATIVE_PASS families=7 cases=896 steps=10112 blocked5008=128' "$T/native.log"
"$T/current-emu" "$CODE" "$T/current-emu.tsv" >"$T/current-emu.log"
grep -F 'ORIGINAL_W2_STATUS_NATIVE_PASS families=7 cases=896 steps=10112 blocked5008=128' "$T/current-emu.log"
cmp "$T/native.tsv" "$T/current-emu.tsv"
export GHIDRA_HEADLESS_MAXMEM=768M
"$G/support/analyzeHeadless" "$T/projects" original_status -import "$CODE" \
  -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
  -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2StatusReplay.java "$T/ghidra.tsv" \
  -deleteProject >"$T/ghidra.log" 2>&1
grep -F 'ORIGINAL_W2_STATUS_GHIDRA_PASS families=7 cases=896 steps=10112 modeled_5008=zero' "$T/ghidra.log"
cmp "$T/native.tsv" "$T/ghidra.tsv"
"$T/native" "$CODE" "$T/native-repeat.tsv" >"$T/native-repeat.log"
cmp "$T/native.tsv" "$T/native-repeat.tsv"
# Native denies unknown MMIO5008 with atomic CPU state (128 cases). Corrupt
# expected bit72 oracle intentionally; independent native/Ghidra must reject it.
if "$T/native" "$CODE" "$T/native-bad.tsv" --bad-oracle >"$T/native-bad.log" 2>&1;then
 echo "native invalid status bit72 oracle falsely accepted" >&2; exit 1
fi
grep -F 'IRAM mismatch family=0' "$T/native-bad.log" >/dev/null
"$G/support/analyzeHeadless" "$T/projects" original_status_bad -import "$CODE" \
  -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
  -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2StatusReplay.java "$T/ghidra-bad.tsv" \
  --bad-oracle -deleteProject >"$T/ghidra-bad.log" 2>&1
grep -F 'ORIGINAL_W2_STATUS_GHIDRA_FAIL full 256-byte IRAM oracle' "$T/ghidra-bad.log" >/dev/null
if grep -q 'ORIGINAL_W2_STATUS_GHIDRA_PASS' "$T/ghidra-bad.log";then
 echo "Ghidra invalid status bit72 oracle falsely accepted" >&2;exit 1
fi
python3 -B - "$T" <<'PY'
import hashlib,json,sys
from pathlib import Path
from collections import Counter
p=Path(sys.argv[1])
digest=lambda name: hashlib.sha256((p/name).read_bytes()).hexdigest()
raw=(p/'native.tsv').read_text().splitlines()
assert len(raw)==896
keys={tuple(x.split('\t')[:5]) for x in raw}
assert len(keys)==896
assert sum(int(x.split('\t')[5]) for x in raw)==10112
assert all(len(x.split('\t'))==22 and len(x.split('\t')[-1])==512 for x in raw)
counts=Counter(int(x.split('\t')[0]) for x in raw)
assert counts=={x:128 for x in range(7)},counts
assert digest('native.tsv')==digest('ghidra.tsv')==digest('native-repeat.tsv')==digest('current-emu.tsv')
result={
 "scope":"original W2 70A1/714E status software branch and optional real original C746 LCALL/RET, independent original native/Ghidra/current EMU",
 "original_code_sha256":"2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54",
 "older_emu_core_commit":"32d3483d59658f67408b1e9a729ee06882918d6b",
 "latest_emu_core_commit":"9ea371f10fcbf415db8ae0e654b18352d83527db",
 "actual_original_7_families":[
  "70A1 direct software bit20.0 clear, input XDATA000F=1, original MOVX write000F=1 and 714E CLR bit72, stop DCD9",
  "70A1 direct XDATA000F=0, triple read and original RET to synthetic DF65, bit72 retained",
  "70A1 direct XDATA000F=10h, stop BEFORE unqualified 7133 LCALL DD40",
  "70A1 direct XDATA000F=20h, stop BEFORE unqualified 715C LCALL CE9C",
  "70A1 software IRAM20 bit0 set, stop BEFORE unknown XDATA5008 read at70AA; native bus denies and preserves CPU",
  "C746 actual original LCALL70A1 with XDATA7E20=5A bit72 set and status000F=1, original nested stack retained; stop DCD9 after original CLR bit72",
  "C746 actual original LCALL70A1 with XDATA7E20=5A bit72 set and status000F=0, original 715F RET to C76B RET to synthetic DF65, bit72 retained"
 ],
 "cases":896,"family_case_counts":dict(sorted(counts.items())),
 "original_machine_steps_per_engine":10112,
 "original_native_ghidra_latest_emu_full_state_equal":True,
 "original_native_repeated_exact":True,
 "original_architecture_trace_sha256":digest('native.tsv'),
 "registers_compared":["ACC","B","PSW","SP","DPTR0","DPTR1","DPS"],
 "iram_bytes_per_case":256,
 "xdata_observation_sites":["000F","7E20","000E","0010"],
 "unqualified_5008_native_read_attempts_denied_atomically":128,
 "unqualified_5008_Ghidra_halts_before_MOVX":True,
 "negative_controls_rejected":["native wrong software bit72 oracle","Ghidra wrong software bit72 oracle"],
 "boundary_executed_after_stop":False,
 "target_C_source_compiled":False,
 "limitations":[
  "Entry at70A1 or C746 manually chosen; synthetic status XDATA000F=0,1,10h,20h has no independent hardware source or IRQ producer evidence.",
  "Some 896 fixtures continue to synthetic status stop DCD9, and other branches stop before original DD40, CE9C, or 5008 read; no unsupported peripheral value invented.",
  "C746 nested LCALL/RET is real code and stack effects, but real scheduler/IRQ admission remains unproved.",
  "No real second-dispatch D2DB registration, physical USB/SATA or any real controller status, power rail/data integrity or firmware release approval.",
  "No source C semantic equivalence, actual target ABI or linked NAS Edition proof."
 ]
}
(p/'summary.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
print("W2_STATUS_ORIGINAL_DIFFERENTIAL_PASS families=7 cases=896 original_steps=10112 MMIO5008_denied=128 mutants_rejected=2")
PY
