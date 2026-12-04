#!/bin/sh
set -eu
[ "$#" -eq 1 ] || { echo "usage: sh test.sh GHIDRA_HOME" >&2; exit 2; }
G=$(cd "$1" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
python3 "$D/install.py" "$G"
python3 "$D/fixture.py" "$T/synthetic.bin"
mkdir "$T/projects"
if ! GHIDRA_HEADLESS_MAXMEM=768M "$G/support/analyzeHeadless" "$T/projects" jms-test \
  -import "$T/synthetic.bin" -loader BinaryLoader \
  -processor 8051:BE:16:JMS56x-W2-experimental -cspec default \
  -scriptPath "$D" -postScript Jms56xTest.java -noanalysis \
  -max-cpu 1 -deleteProject >"$T/test.log" 2>&1; then
  cat "$T/test.log"; exit 1
fi
if ! grep -q 'JMS56X_PASS checks=227' "$T/test.log"; then
  cat "$T/test.log"; exit 1
fi
grep -E 'JMS56X_PASS|uEXTMEM1234|uEXTMEM5678' "$T/test.log"
python3 - "$T/stock.bin" <<'PY'
from pathlib import Path
import sys
Path(sys.argv[1]).write_bytes(bytes.fromhex("74 29 04 90 12 34 f0 22"))
PY
if ! GHIDRA_HEADLESS_MAXMEM=768M "$G/support/analyzeHeadless" "$T/projects" stock-test \
  -import "$T/stock.bin" -loader BinaryLoader -processor 8051:BE:16:default \
  -cspec default -scriptPath "$D" -postScript StockSmoke.java -noanalysis \
  -max-cpu 1 -deleteProject >"$T/stock.log" 2>&1; then
  cat "$T/stock.log"; exit 1
fi
if ! grep -q STOCK_8051_PASS "$T/stock.log"; then cat "$T/stock.log"; exit 1; fi
grep STOCK_8051_PASS "$T/stock.log"
