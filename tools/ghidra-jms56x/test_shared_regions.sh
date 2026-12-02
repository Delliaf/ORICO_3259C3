#!/bin/sh
# Owner-local W2 and verified graph only. Never publish generated C or P-code.
set -eu
[ "$#" -eq 4 ] || { echo "usage: sh test_shared_regions.sh GHIDRA W2_CODE PCODE_TSV NEW_PRIVATE_OUT" >&2; exit 2; }
G=$(cd "$1" && pwd); C=$(realpath "$2"); P=$(realpath "$3")
D=$(cd "$(dirname "$0")" && pwd)
umask 077; mkdir "$4"; T=$(cd "$4" && pwd); mkdir "$T/projects"
export GHIDRA_HEADLESS_MAXMEM=768M
python3 "$D/install_alu_profiles.py" "$G"
python3 "$D/test_shared_regions.py"
python3 "$D/shared_regions.py" "$C" "$P" "$T/regions"
python3 "$D/shared_regions.py" "$C" "$P" "$T/region-check"
diff -r "$T/regions" "$T/region-check"
PLAN="$T/regions/plan.tsv"
headless(){
 name=$1; plan=$2; budget=$3; out="$T/$name-export"
 H=$(sha256sum "$plan"|cut -d' ' -f1)
 "$G/support/analyzeHeadless" "$T/projects" "$name" -import "$C" -loader BinaryLoader \
  -processor 8051:BE:16:JMS56x-W2-alu-experimental -cspec default -noanalysis -max-cpu 1 \
  -scriptPath "$D" -postScript SharedRegionDecompile.java "$plan" "$H" "$out" "$budget" -deleteProject >"$T/$name.log" 2>&1
 grep -F SHARED_REGION_DECOMPILE_PASS "$T/$name.log"
 grep -q 'REPORT: Import succeeded' "$T/$name.log"
 python3 "$D/verify_shared_regions.py" "$C" "$P" "$plan" "$out" --bank 0
}
headless shared "$PLAN" 15
# Retry any incomplete entry separately, never modify its body or force a call.
python3 - "$PLAN" "$T/shared-export/functions.tsv" "$T/retry.tsv" <<'PY'
from pathlib import Path
import csv,sys
plan,manifest,retry=map(Path,sys.argv[1:])
with manifest.open() as f:
    rows=list(csv.DictReader(f,delimiter="\t"))
failed={int(r["entry"],16) for r in rows if r["status"]=="failed"}
lines=plan.read_text().splitlines()
selected=[line for line in lines[1:] if line.startswith("F\t") and int(line.split("\t")[1]) in failed]
assert len(selected)==len(failed)
retry.write_text("\n".join([lines[0]]+selected)+"\n")
PY
if [ "$(wc -l < "$T/retry.tsv")" -gt 1 ]; then
 headless retry "$T/retry.tsv" 90
fi
python3 - "$T" <<'PY'
from pathlib import Path
import csv,sys
t=Path(sys.argv[1])
def read(p):
    with p.open() as f:return list(csv.DictReader(f,delimiter="\t"))
first=read(t/"shared-export/functions.tsv")
assert len(first)==110
status={r["entry"]:r["status"] for r in first}
retry=t/"retry-export/functions.tsv"
if retry.exists():
    for r in read(retry):
        assert status[r["entry"]]=="failed"
        status[r["entry"]]=r["status"]
assert len(status)==110 and set(status.values())=={"completed"},status
PY
echo SHARED_REGION_FULL_PASS
