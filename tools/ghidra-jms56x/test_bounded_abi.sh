#!/bin/sh
# Bounded W2 bank0 ABI analysis and dynamic replay.
# Owner-local original only. Do not upload outputs or run with private input in CI.
set -eu
[ "$#" -eq 4 ] || { echo "usage: sh test_bounded_abi.sh GHIDRA OWNER_SPI_ZIP PINNED_E0_ROOT NEW_PRIVATE_OUT" >&2; exit 2; }
G=$(cd "$1" && pwd); SPI=$(realpath "$2"); E=$(cd "$3" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
umask 077
mkdir "$4"; T=$(cd "$4" && pwd)
mkdir "$T/projects"
python3 "$D/install_alu_profiles.py" "$G"
python3 "$D/install_b0_analysis.py" "$G"
export GHIDRA_HEADLESS_MAXMEM=768M
run(){
 name=$1; lang=$2; input=$3; marker=$4; shift 4
 "$G/support/analyzeHeadless" "$T/projects" "$name" -import "$input" -loader BinaryLoader \
  -processor "$lang" -cspec default -noanalysis -max-cpu 1 -scriptPath "$D" \
  -postScript "$@" -deleteProject >"$T/$name.log" 2>&1
 grep -F "$marker" "$T/$name.log"
 grep -q 'REPORT: Import succeeded' "$T/$name.log"
}
for b in 0 1; do
 R="$T/b${b}w2"
 python3 "$D/code_context.py" "$SPI" --emulator-root "$E" --ghidra "$G" --out "$R" --bank "$b" --window 2 --profile jms56x-w2-alu --prepare-only
 run "b$b-bounded" 8051:BE:16:JMS56x-W2-b0-analysis "$R/segment-0.bin" \
  'ORIGINAL_ABI_PROBE_PASS banks=1 reads=45 writes=75 copies=20 traps=24 checks=5560 steps=16902' OriginalABIProbe.java
 run "b$b-dynamic" 8051:BE:16:JMS56x-W2-alu-experimental "$R/segment-0.bin" \
  'ORIGINAL_ABI_PROBE_PASS banks=4 reads=180 writes=300 copies=80 traps=96 checks=22228 steps=67608' OriginalABIProbe.java
 run "b$b-export" 8051:BE:16:JMS56x-W2-b0-analysis "$R/segment-0.bin" \
  'BOUNDED_ABI_EXPORT_PASS functions=4 params=18 instructions=72 edges=80' BoundedABIExport.java "$T/export-b$b"
done
diff -r "$T/export-b0" "$T/export-b1"
echo ABI_FOUR_REPLAY_AND_EXPORT_PASS
