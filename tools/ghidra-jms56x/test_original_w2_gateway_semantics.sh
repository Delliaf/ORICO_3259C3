#!/bin/sh
# Full original W2 7702/DADF machine/P-code/scoped-original-C test.
# Owner-only offline original W2 input; absolutely no physical I/O or firmware
# generation. Requires actual pinned original-Ghidra C source reexport.
set -eu
[ "$#" -eq 5 ] || { echo "usage: $0 GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_EMULATOR_CORE LATEST_PINNED_EMULATOR_CORE FRESH_PRIVATE_OUTPUT" >&2; exit 2; }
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
python3 -B "$D/original_w2_gateway_c_plan.py" "$S" --out "$T/plan" >"$T/plan.log"
grep -F 'ORIGINAL_W2_GATEWAY_DECOMP_PLAN_PASS entries=2 7702=13 DADF=6' "$T/plan.log"
"$G/support/analyzeHeadless" "$T/projects" gateway_source -import "$CODE" \
  -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
  -noanalysis -max-cpu 1 -scriptPath "$D" -postScript ClassifiedDecompile.java \
  "$T/plan/plan.tsv" "$(sha256sum "$T/plan/plan.tsv" | cut -d' ' -f1)" "$T/plan/export" \
  -deleteProject >"$T/gateway-source.log" 2>&1
grep -F 'CLASSIFIED_DECOMPILE_PASS view=w2 instructions=29363 pcode_ops=343054 edges=32317 completed=2 failed=0 code_unchanged=true' "$T/gateway-source.log"
cmp "$T/plan/export/pcode.tsv" "$S/owner-decompile.S2gDec/original-plan/w2/export/pcode.tsv"
cmp "$T/plan/export/raw-edges.tsv" "$S/owner-decompile.S2gDec/original-plan/w2/export/raw-edges.tsv"
python3 -B "$D/adapt_original_w2_gateway_c.py" "$T/plan/export/c" "$T/adapter" >"$T/adapter.log"
grep -F 'W2_GATEWAY_SOURCE_ADAPT_PASS source=7702.c' "$T/adapter.log"
grep -F 'W2_GATEWAY_SOURCE_ADAPT_PASS source=DADF.c' "$T/adapter.log"
# Independently pin the CURRENT EMU checkout as of this checkpoint,
# without modifying or changing its role-owned source worktree.
for spec in \
  'cpu.c 8bd89b80d7070b0d1ba7bcf152de7ce7e80ff596' \
  'cpu.h b6ef4ddde296a36a0ecaf445ec343754b61c198b' \
  'w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8'
do
  set -- $spec
  test "$(git hash-object "$L/$1")" = "$2"
done
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" \
    "$N/cpu.c" "$D/original_w2_gateway_native.c" -o "$T/native"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$L" \
    "$L/cpu.c" "$D/original_w2_gateway_native.c" -o "$T/current-emu"
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$T/adapter" \
    "$D/compiled_original_w2_gateway_effects.c" -o "$T/compiled"
"$T/native" "$CODE" "$T/native.tsv" >"$T/native.log"
grep -F 'ORIGINAL_W2_GATEWAY_NATIVE_PASS paths=3 cases=384 steps=2560' "$T/native.log"
"$T/compiled" "$T/compiled.tsv" >"$T/compiled.log"
grep -F 'W2_GATEWAY_COMPILED_SCOPED_C_PASS entries=2 cases=384 iram_bytes=256 xdata_sites=6' "$T/compiled.log"
python3 -B "$D/compare_original_w2_gateway_scoped_c.py" "$T/native.tsv" "$T/compiled.tsv" >"$T/compare.log"
grep -F 'W2_GATEWAY_SCOPED_GENERATED_C_COMPARE_PASS entries=2 cases=384' "$T/compare.log"
export GHIDRA_HEADLESS_MAXMEM=768M
"$G/support/analyzeHeadless" "$T/projects" gateway_pcode -import "$CODE" \
  -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
  -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2GatewayReplay.java "$T/ghidra.tsv" \
  -deleteProject >"$T/ghidra.log" 2>&1
grep -F 'ORIGINAL_W2_GATEWAY_GHIDRA_PASS paths=3 cases=384 steps=2560' "$T/ghidra.log"
cmp "$T/native.tsv" "$T/ghidra.tsv"
"$T/native" "$CODE" "$T/native-repeat.tsv" >"$T/native-repeat.log"
cmp "$T/native.tsv" "$T/native-repeat.tsv"
"$T/current-emu" "$CODE" "$T/current-emu.tsv" >"$T/current-emu.log"
grep -F 'ORIGINAL_W2_GATEWAY_NATIVE_PASS paths=3 cases=384 steps=2560' "$T/current-emu.log"
cmp "$T/native.tsv" "$T/current-emu.tsv"
# Intentional invalid IRAM oracle must be rejected independently by all three.
if "$T/native" "$CODE" "$T/native-bad.tsv" --bad-oracle >"$T/native-bad.log" 2>&1;then
 echo "native invalid oracle falsely accepted" >&2;exit 1
fi
grep -F 'W2_GATEWAY_NATIVE_FAIL full IRAM independent oracle' "$T/native-bad.log" >/dev/null
"$T/compiled" "$T/compiled-bad.tsv" --bad-oracle >"$T/compiled-bad.log"
if python3 -B "$D/compare_original_w2_gateway_scoped_c.py" "$T/native.tsv" "$T/compiled-bad.tsv" >"$T/compiled-bad-compare.log" 2>&1;then
 echo "adapted generated C invalid oracle falsely accepted" >&2;exit 1
fi
grep -F 'AssertionError: (0,' "$T/compiled-bad-compare.log" >/dev/null
"$G/support/analyzeHeadless" "$T/projects" gateway_pcode_bad -import "$CODE" \
  -loader BinaryLoader -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default \
  -noanalysis -max-cpu 1 -scriptPath "$D" -postScript OriginalW2GatewayReplay.java \
  "$T/ghidra-bad.tsv" --bad-oracle -deleteProject >"$T/ghidra-bad.log" 2>&1
grep -F 'ORIGINAL_W2_GATEWAY_GHIDRA_FAIL full 256-byte IRAM oracle' "$T/ghidra-bad.log" >/dev/null
if grep -q 'ORIGINAL_W2_GATEWAY_GHIDRA_PASS' "$T/ghidra-bad.log";then
 echo "Ghidra invalid oracle falsely accepted" >&2;exit 1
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
assert sum(int(x.split('\t')[5]) for x in raw)==2560
assert all(len(x.split('\t'))==25 for x in raw)
assert digest('native.tsv')==digest('ghidra.tsv')==digest('native-repeat.tsv')==digest('current-emu.tsv')
r={
 "scope":"original W2 7702/DADF bounded producer/gate: native vs Ghidra machine/P-code, reversible adapted emitted C on IRAM/XDATA only",
 "original_code_sha256":"2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54",
 "original_emulator_core_commit":"32d3483d59658f67408b1e9a729ee06882918d6b",
 "latest_emulator_core_commit":"ef74883c9febd9d6a8fac320f840cd75593b11ab",
 "latest_emu_original_gateway_trace_exact":True,
 "entries":["7702","DADF"],"original_ret_shaped_source_regions":2,
 "paths":["DADF directly", "7702 software bit72 set -> LJMP DADF", "7702 bit72 clear -> XDATA3401 OR20"],
 "cases":384,"original_machine_steps_per_engine":2560,
 "original_native_ghidra_byte_exact":True,
 "original_native_repeated_exact":True,
 "original_architecture_trace_sha256":digest('native.tsv'),
 "adapted_original_ghidra_c_IRAM_XDATA_equal":True,
 "adapter_is_exactly_reversible_except_explicit_space_and_DPS_bindings":True,
 "original_compiled_scoped_C_trace_sha256":digest('compiled.tsv'),
 "full_iram_bytes_per_case":256,"xdata_comparison_sites":["7E20","3401","7E1F","7E21","3400","3402"],
 "negative_controls_rejected":["native wrong IRAM oracle","Ghidra wrong IRAM oracle","compiled C wrong IRAM comparison"],
 "original_pcode_and_cfg_exact_saved_export":True,
 "limitations":[
  "No real chip entry at 7702 or DADF proved; execution uses synthetic caller RET stack.",
  "External modeled software XDATA addresses are not evidence of physical MMIO semantics.",
  "Generated Ghidra C is reproducibly ADAPTED by pointer-address binding and incoming DPS initialization; cannot claim unmodified compiled C equivalence.",
  "Ghidra C does not represent original ACC/DPTR/PSW/SP updates; source effects verified only in 256B IRAM and selected XDATA bytes.",
  "No callback C746 delivery or physical reconnect/USB/SATA/disk/power behavior is proven."
 ]
}
(p/'summary.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
print("W2_GATEWAY_TRIPLE_ENGINE_SCOPED_PASS paths=3 cases=384 original_steps=2560 mutants_rejected=3")
PY
