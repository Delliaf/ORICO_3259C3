#!/bin/sh
# Owner-local outputs only; never publish C/P-code/original images.
set -eu
[ "$#" -eq 7 ] || { echo "usage: sh test_w1_batch.sh GHIDRA W1_B0 W1_B1 PCODE_B0 PCODE_B1 PINNED_EVIDENCE NEW_PRIVATE_OUT" >&2; exit 2; }
G=$(cd "$1" && pwd); C0=$(realpath "$2"); C1=$(realpath "$3"); P0=$(realpath "$4"); P1=$(realpath "$5"); EV=$(cd "$6" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
umask 077; mkdir "$7"; T=$(cd "$7" && pwd); mkdir "$T/projects"
export GHIDRA_HEADLESS_MAXMEM=768M
python3 "$D/install_alu_profiles.py" "$G"
for b in 0 1; do
 if [ "$b" = 0 ]; then
  C=$C0; P=$P0
  MARKER='W1_BATCH_DECOMPILE_PASS bank=0 functions=447 completed=447 failed=0 labels=20 instructions=5119 call_edges=320 memory_rows=2872 code_unchanged=true'
 else
  C=$C1; P=$P1
  MARKER='W1_BATCH_DECOMPILE_PASS bank=1 functions=86 completed=86 failed=0 labels=11 instructions=1773 call_edges=127 memory_rows=936 code_unchanged=true'
 fi
 python3 "$D/w1_function_plan.py" "$C" "$P" "$EV" "$T/functions-b$b" --bank "$b"
 PLAN="$T/functions-b$b/functions.tsv"
 H=$(sha256sum "$PLAN"|cut -d' ' -f1)
 "$G/support/analyzeHeadless" "$T/projects" "batch-b$b" -import "$C" -loader BinaryLoader \
  -processor 8051:BE:16:JMS56x-W1-alu-experimental -cspec default -noanalysis -max-cpu 1 \
  -scriptPath "$D" -postScript W1BatchDecompile.java "$PLAN" "$H" "$T/batch-b$b" -deleteProject >"$T/batch-b$b.log" 2>&1
 grep -F "$MARKER" "$T/batch-b$b.log"
 grep -q 'REPORT: Import succeeded' "$T/batch-b$b.log"
 python3 "$D/verify_w1_batch.py" "$C" "$P" "$PLAN" "$T/batch-b$b" --bank "$b"
done
echo W1_BATCH_FULL_PASS
