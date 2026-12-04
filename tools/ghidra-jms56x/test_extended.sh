#!/bin/sh
# Synthetic regressions only. Use separate Ghidra installation if other agents
# are actively compiling language specs. Explicit hypotheses are not silicon evidence.
set -eu
[ "$#" -eq 2 ] || { echo "usage: sh test_extended.sh GHIDRA_HOME PINNED_E0_ROOT" >&2; exit 2; }
G=$(cd "$1" && pwd)
E=$(cd "$2" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
sh "$D/test.sh" "$G"
python3 "$D/test_import.py" "$G" "$E"
python3 "$D/test_page_evidence.py"
python3 - "$T/fixture.bin" <<'PY'
from pathlib import Path
import sys
Path(sys.argv[1]).write_bytes(bytes.fromhex("e2 e3 f2 f3"))
PY
mkdir "$T/projects"
for page in A0 96; do
    python3 "$D/page_hypothesis.py" "$G" --sfr "0x$page" --ack-hypothesis
    if ! GHIDRA_HEADLESS_MAXMEM=768M "$G/support/analyzeHeadless" "$T/projects" "page$page" \
      -import "$T/fixture.bin" -loader BinaryLoader \
      -processor "8051:BE:16:JMS56x-W2-page${page}-hypothesis" -cspec default -noanalysis \
      -max-cpu 1 -scriptPath "$D" -postScript PageHypothesisTest.java "0x$page" -deleteProject >"$T/page$page.log" 2>&1; then
      cat "$T/page$page.log";exit 1
    fi
    if ! grep -q 'MOVX_HYPOTHESIS_PASS checks=12293' "$T/page$page.log"; then cat "$T/page$page.log"; exit 1;fi
    grep MOVX_HYPOTHESIS_PASS "$T/page$page.log"
done
python3 "$D/test_context.py" "$G" "$E"
echo EXTENDED_REGRESSION_PASS
