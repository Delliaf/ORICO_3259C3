#!/bin/sh
# Owner-local original SPI only. Generated P-code, context tables and projects
# must remain private. Never run this with original inputs on public CI.
set -eu
[ "$#" -eq 5 ] || { echo "usage: sh test_context_flow.sh GHIDRA OWNER_SPI_ZIP PINNED_E0_ROOT PHASE20_EVIDENCE NEW_PRIVATE_OUT" >&2; exit 2; }
G=$(cd "$1" && pwd); SPI=$(realpath "$2"); E=$(cd "$3" && pwd); EV=$(cd "$4" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
umask 077; mkdir "$5"; T=$(cd "$5" && pwd); mkdir "$T/projects"
export GHIDRA_HEADLESS_MAXMEM=768M
python3 "$D/install_alu_profiles.py" "$G"
python3 "$D/phase20_plan.py" "$SPI" --emulator-root "$E" --evidence "$EV" --out "$T/dispatch"
headless(){
 name=$1; input=$2; marker=$3; shift 3
 "$G/support/analyzeHeadless" "$T/projects" "$name" -import "$input" -loader BinaryLoader \
  -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default -noanalysis -max-cpu 1 \
  -scriptPath "$D" -postScript "$@" -deleteProject >"$T/$name.log" 2>&1
 grep -F "$marker" "$T/$name.log"
 grep -q 'REPORT: Import succeeded' "$T/$name.log"
}
python3 - "$T/fixture.bin" <<'PY'
from pathlib import Path
import sys
Path(sys.argv[1]).write_bytes(bytes.fromhex("75 d0 00 90 12 34 74 42 f0 12 00 10 90 56 78 22 e0 22"))
PY
headless fixture "$T/fixture.bin" 'FLOW_PCODE_EXPORT_PASS visited=9 bytes=18 ops=95 edges=8 conflicts=0 unresolved=0' ExportFlowPcode.java "$T/fixture-export" fixture
python3 "$D/test_pcode_flow.py" --fixture "$T/fixture.bin" "$T/fixture-export/pcode.tsv"
for b in 0 1; do
 R="$T/b${b}w2"
 python3 "$D/code_context.py" "$SPI" --emulator-root "$E" --ghidra "$G" --out "$R" --bank "$b" --window 2 --profile jms56x-w2-alu --prepare-only
 headless "flow-b$b" "$R/segment-0.bin" 'FLOW_PCODE_EXPORT_PASS visited=25590 bytes=48188 ops=299982 edges=28221 conflicts=0 unresolved=11' ExportFlowPcode.java "$T/export-b$b" "$T/dispatch/dispatch.tsv"
 python3 "$D/pcode_flow.py" "$R/segment-0.bin" "$T/export-b$b/pcode.tsv" "$T/result-b$b"
 python3 "$D/context_flow.py" "$R/segment-0.bin" "$T/export-b$b/pcode.tsv" "$T/context-b$b"
 python3 "$D/flow_annotation_plan.py" "$R/segment-0.bin" "$T/export-b$b/pcode.tsv" "$T/context-b$b" "$T/annotation-b$b.tsv"
 H=$(sha256sum "$T/annotation-b$b.tsv" | cut -d' ' -f1)
 headless "annotate-b$b" "$R/segment-0.bin" 'FLOW_ANNOTATE_PASS memory=4869 calls=96 code_unchanged=true' AnnotateFlowSites.java "$T/annotation-b$b.tsv" "$H"
done
diff -r "$T/export-b0" "$T/export-b1"
diff -r "$T/result-b0" "$T/result-b1"
diff -r "$T/context-b0" "$T/context-b1"
cmp "$T/annotation-b0.tsv" "$T/annotation-b1.tsv"
echo CONTEXT_FLOW_FULL_PASS
