#!/bin/sh
# Owner-local original only. Do not use in public CI or upload output.
set -eu
[ "$#" -eq 5 ] || { echo "usage: sh test_original.sh GHIDRA SPI_ZIP PINNED_E0_ROOT PHASE20_EVIDENCE NEW_PRIVATE_OUTPUT" >&2; exit 2; }
G=$(cd "$1" && pwd); SPI=$(realpath "$2"); E=$(cd "$3" && pwd); EV=$(cd "$4" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
umask 077
mkdir "$5"; OUT=$(cd "$5" && pwd)
export GHIDRA_HEADLESS_MAXMEM=768M
python3 "$D/phase20_plan.py" "$SPI" --emulator-root "$E" --evidence "$EV" --out "$OUT/dispatch"
python3 "$D/install_sp_profiles.py" "$G"
python3 - "$OUT/sp-fixture.bin" <<'PY'
from pathlib import Path
import sys
b=bytearray(33);b[:22]=bytes.fromhex("75 81 40 e5 81 85 81 20 75 81 50 85 20 81 c0 e0 d0 21 12 00 20 e2");b[32]=0x22
Path(sys.argv[1]).write_bytes(b)
PY
mkdir "$OUT/fixtures"
for w in 1 2; do
  "$G/support/analyzeHeadless" "$OUT/fixtures" "sp-w$w" -import "$OUT/sp-fixture.bin" -loader BinaryLoader \
    -processor "8051:BE:16:JMS56x-W${w}-SP-experimental" -cspec default -noanalysis -max-cpu 1 \
    -scriptPath "$D" -postScript SPAliasTest.java -deleteProject >"$OUT/sp-w$w.log" 2>&1
  grep SP_ALIAS_PASS "$OUT/sp-w$w.log" || { tail -30 "$OUT/sp-w$w.log";exit 1; }
done
for b in 0 1; do
  for w in 1 2; do
    R="$OUT/b${b}w$w"
    python3 "$D/code_context.py" "$SPI" --emulator-root "$E" --ghidra "$G" --out "$R" --bank "$b" --window "$w" \
      --profile "jms56x-w${w}-sp" --prepare-only
    mkdir "$R/project"
    if [ "$w" = 1 ]; then
      if [ "$b" = 0 ]; then
        sha=1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac; size=44540; pc=0xa1df; sp=0x5f
      else
        sha=dcbb5c96115da314c6f8b9cc217b667b3a3bc40b630dfef61c953a703bf52fac; size=10236; pc=0x22db; sp=0x4b
      fi
      set -- -postScript OriginalDispatchProbe.java w1 "$sha" "$size" "$pc" "$sp"
    else
      set -- -postScript OriginalDispatchProbe.java w2 "$OUT/dispatch/dispatch.tsv" -postScript Phase20Annotate.java "$OUT/dispatch/dispatch.tsv"
    fi
    "$G/support/analyzeHeadless" "$R/project" "original-b${b}w$w" -import "$R/segment-0.bin" -loader BinaryLoader \
      -processor "8051:BE:16:JMS56x-W${w}-SP-experimental" -cspec default -noanalysis -max-cpu 1 -scriptPath "$D" \
      -postScript SparseCode.java "$R/map.tsv" "$@" >"$R/analysis.log" 2>&1
    grep SPARSE_CODE_PASS "$R/analysis.log" || exit 1
    grep 'ORIGINAL_SP_PROBE.*match=true' "$R/analysis.log" || { tail -25 "$R/analysis.log";exit 1; }
    if [ "$w" = 1 ]; then grep ORIGINAL_W1_PROBE_PASS "$R/analysis.log" || exit 1
    else grep ORIGINAL_W2_PROBE_PASS "$R/analysis.log" && grep PHASE20_ANNOTATE_PASS "$R/analysis.log" || exit 1;fi
  done
done
echo ORIGINAL_FOUR_VIEW_PASS
