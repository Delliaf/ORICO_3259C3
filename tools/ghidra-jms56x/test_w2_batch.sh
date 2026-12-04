#!/bin/sh
# Owner-local original SPI and analysis output only.
set -eu
[ "$#" -eq 6 ] || { echo "usage: sh test_w2_batch.sh GHIDRA OWNER_SPI_ZIP PINNED_E0_ROOT PHASE20_EVIDENCE LABEL_EVIDENCE NEW_PRIVATE_OUT" >&2; exit 2; }
G=$(cd "$1" && pwd); SPI=$(realpath "$2"); E=$(cd "$3" && pwd); EV=$(cd "$4" && pwd); LABEL=$(cd "$5" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
umask 077; mkdir "$6"; T=$(cd "$6" && pwd); mkdir "$T/projects"
export GHIDRA_HEADLESS_MAXMEM=768M
python3 "$D/install_alu_profiles.py" "$G"
python3 "$D/install_b0_analysis.py" "$G"
python3 "$D/phase20_plan.py" "$SPI" --emulator-root "$E" --evidence "$EV" --out "$T/dispatch"
for b in 0 1; do
 python3 "$D/code_context.py" "$SPI" --emulator-root "$E" --ghidra "$G" --out "$T/b${b}w2" --bank "$b" --window 2 --profile jms56x-w2-alu --prepare-only
done
C="$T/b0w2/segment-0.bin"; C1="$T/b1w2/segment-0.bin"
cmp "$C" "$C1"
headless(){
 name=$1; code=$2; profile=$3; marker=$4; shift 4
 "$G/support/analyzeHeadless" "$T/projects" "$name" -import "$code" -loader BinaryLoader \
  -processor "$profile" -cspec default -noanalysis -max-cpu 1 -scriptPath "$D" \
  -postScript "$@" -deleteProject >"$T/$name.log" 2>&1
 grep -F "$marker" "$T/$name.log"
 grep -q 'REPORT: Import succeeded' "$T/$name.log"
}
headless graph "$C" 8051:BE:16:JMS56x-W2-alu-experimental 'FLOW_PCODE_EXPORT_PASS visited=25590 bytes=48188 ops=299982 edges=28221 conflicts=0 unresolved=11' ExportFlowPcode.java "$T/graph" "$T/dispatch/dispatch.tsv"
P="$T/graph/pcode.tsv"
python3 "$D/w2_function_plan.py" "$C" "$P" "$LABEL" "$T/functions"
PLAN="$T/functions/functions.tsv"; H=$(sha256sum "$PLAN"|cut -d' ' -f1)
headless batch "$C" 8051:BE:16:JMS56x-W2-alu-experimental 'W2_BATCH_DECOMPILE_PASS bank=0 functions=295 completed=295 failed=0 labels=12 instructions=11248 call_edges=464 memory_rows=8810 code_unchanged=true' W2BatchDecompile.java "$PLAN" "$H" "$T/export"
python3 "$D/verify_w2_batch.py" "$C" "$P" "$PLAN" "$T/export" --bank 0
headless bounded "$C1" 8051:BE:16:JMS56x-W2-b0-analysis 'BOUNDED_ABI_EXPORT_PASS functions=4 params=18 instructions=72 edges=80' BoundedABIExport.java "$T/abi"
python3 "$D/index_w2_variants.py" "$C" "$P" "$T/export" "$T/abi" "$T/index"
echo W2_BATCH_FULL_PASS
